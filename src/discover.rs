//! Config discovery and parsing.
//!
//! Claude Code settings JSON is parsed properly. Codex `config.toml` +
//! `rules/*.rules` and Cursor allowlist JSON are parsed best-effort:
//! schemas there are less stable / less documented, so allowvet extracts
//! the keys it understands and says so in the report notes.

use crate::json::{self, Value};
use crate::rules::AgentConfig;
use std::fs;
use std::path::{Path, PathBuf};

pub fn label_for(agent: &str) -> &'static str {
    match agent {
        "claude-code" => "Claude Code",
        "codex" => "Codex",
        "cursor" => "Cursor",
        _ => "Agent",
    }
}

fn read_file(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Scan entry point: a config file, or a directory to auto-discover in.
pub fn discover(path: &Path) -> Result<Vec<AgentConfig>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot access {}: {e}", path.display()))?;
    if meta.is_file() {
        let cfg = parse_single_file(path)?;
        return Ok(vec![cfg]);
    }
    if !meta.is_dir() {
        return Err(format!(
            "{} is neither a file nor a directory",
            path.display()
        ));
    }
    let mut found = discover_in_dir(path)?;
    if found.is_empty() {
        // Look a few levels down for .claude/.codex/.cursor directories
        // (e.g. scanning a monorepo root or an examples/ folder).
        let mut roots = Vec::new();
        collect_agent_roots(path, 0, &mut roots);
        for root in roots {
            for cfg in discover_in_dir(&root)? {
                merge_into(&mut found, cfg);
            }
        }
    }
    if found.is_empty() {
        return Err(format!(
            "no agent permission config found under {} (looked for .claude/settings*.json, .codex/config.toml, .codex/rules/*.rules, .cursor/*.json)",
            path.display()
        ));
    }
    // Stable agent order regardless of filesystem walk order.
    found.sort_by_key(|c| match c.agent {
        "claude-code" => 0,
        "codex" => 1,
        _ => 2,
    });
    Ok(found)
}

fn merge_into(found: &mut Vec<AgentConfig>, cfg: AgentConfig) {
    if let Some(existing) = found.iter_mut().find(|c| c.agent == cfg.agent) {
        existing.merge(cfg);
    } else {
        found.push(cfg);
    }
}

fn collect_agent_roots(dir: &Path, depth: usize, roots: &mut Vec<PathBuf>) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches!(name.as_str(), ".git" | "target" | "node_modules") {
            continue;
        }
        if matches!(name.as_str(), ".claude" | ".codex" | ".cursor") {
            if let Some(parent) = path.parent() {
                let parent = parent.to_path_buf();
                if !roots.contains(&parent) {
                    roots.push(parent);
                }
            }
            continue;
        }
        collect_agent_roots(&path, depth + 1, roots);
    }
}

/// Known config locations relative to one project root.
fn discover_in_dir(root: &Path) -> Result<Vec<AgentConfig>, String> {
    let mut found: Vec<AgentConfig> = Vec::new();

    // Claude Code: .claude/settings.json, settings.local.json, settings.*.json
    let claude_dir = root.join(".claude");
    if claude_dir.is_dir() {
        let mut files: Vec<PathBuf> = Vec::new();
        if let Ok(entries) = fs::read_dir(&claude_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("settings") && name.ends_with(".json") {
                    files.push(entry.path());
                }
            }
        }
        files.sort();
        // settings.local.json last so its defaultMode wins in the merge.
        files.sort_by_key(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().contains("local"))
                .unwrap_or(false)
        });
        for file in files {
            merge_into(&mut found, parse_claude_file(&file)?);
        }
    }

    // Codex: .codex/config.toml + .codex/rules/*.rules (also bare
    // config.toml / rules/ at the root when they look like Codex files).
    let codex_toml = root.join(".codex").join("config.toml");
    if codex_toml.is_file() {
        merge_into(&mut found, parse_codex_toml(&codex_toml)?);
    } else {
        let bare = root.join("config.toml");
        if bare.is_file() {
            let text = read_file(&bare)?;
            if text.contains("approval_policy") || text.contains("sandbox_mode") {
                merge_into(&mut found, parse_codex_toml_text(&bare, &text));
            }
        }
    }
    for rules_dir in [root.join(".codex").join("rules"), root.join("rules")] {
        if rules_dir.is_dir() {
            let mut files: Vec<PathBuf> = Vec::new();
            if let Ok(entries) = fs::read_dir(&rules_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.ends_with(".rules") {
                        files.push(entry.path());
                    }
                }
            }
            files.sort();
            for file in files {
                let text = read_file(&file)?;
                if text.contains("prefix_rule") {
                    merge_into(&mut found, parse_codex_rules_text(&file, &text));
                }
            }
        }
    }

    // Cursor: .cursor/*.json (settings/allowlist shapes vary), plus a
    // .vscode/settings.json that carries cursor.* keys.
    let cursor_dir = root.join(".cursor");
    if cursor_dir.is_dir() {
        let mut files: Vec<PathBuf> = Vec::new();
        if let Ok(entries) = fs::read_dir(&cursor_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".json") {
                    files.push(entry.path());
                }
            }
        }
        files.sort();
        for file in files {
            if let Some(cfg) = parse_cursor_file(&file)? {
                merge_into(&mut found, cfg);
            }
        }
    }
    let vscode = root.join(".vscode").join("settings.json");
    if vscode.is_file() {
        let text = read_file(&vscode)?;
        if text.to_ascii_lowercase().contains("cursor") {
            if let Some(cfg) = parse_cursor_text(&vscode, &text)? {
                merge_into(&mut found, cfg);
            }
        }
    }

    Ok(found)
}

fn parse_single_file(path: &Path) -> Result<AgentConfig, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let text = read_file(path)?;
    if name.ends_with(".rules") {
        return Ok(parse_codex_rules_text(path, &text));
    }
    if name.ends_with(".toml") {
        return Ok(parse_codex_toml_text(path, &text));
    }
    if name.ends_with(".json") {
        let lower = text.to_ascii_lowercase();
        if lower.contains("\"permissions\"")
            || name.starts_with("settings") && lower.contains("\"allow\"")
        {
            return parse_claude_text(path, &text);
        }
        if let Some(cfg) = parse_cursor_text(path, &text)? {
            return Ok(cfg);
        }
        return Err(format!(
            "{}: JSON file with neither Claude Code \"permissions\" nor a recognizable Cursor allowlist",
            path.display()
        ));
    }
    Err(format!(
        "{}: unsupported file (expected settings*.json, config.toml, *.rules or a Cursor allowlist JSON)",
        path.display()
    ))
}

// ---------------------------------------------------------------- Claude

fn parse_claude_file(path: &Path) -> Result<AgentConfig, String> {
    parse_claude_text(path, &read_file(path)?)
}

pub fn parse_claude_text(path: &Path, text: &str) -> Result<AgentConfig, String> {
    let value = json::parse(text).map_err(|e| format!("{}: invalid JSON: {e}", path.display()))?;
    let mut cfg = AgentConfig::new("claude-code", label_for("claude-code"));
    cfg.files.push(path.display().to_string());
    let perms = value.get("permissions").cloned().unwrap_or(Value::Null);
    let source = if perms == Value::Null { &value } else { &perms };
    if let Some(v) = source.get("allow") {
        cfg.allow = v.string_items();
    }
    if let Some(v) = source.get("ask") {
        cfg.ask = v.string_items();
    }
    if let Some(v) = source.get("deny") {
        cfg.deny = v.string_items();
    }
    if let Some(mode) = source.get("defaultMode").and_then(Value::as_str) {
        cfg.mode = Some(mode.to_string());
    }
    if cfg.allow.is_empty() && cfg.ask.is_empty() && cfg.deny.is_empty() && cfg.mode.is_none() {
        cfg.notes.push(
            "no permissions.allow/ask/deny rules found; everything prompts by default".into(),
        );
    }
    Ok(cfg)
}

// ---------------------------------------------------------------- Codex

fn parse_codex_toml(path: &Path) -> Result<AgentConfig, String> {
    Ok(parse_codex_toml_text(path, &read_file(path)?))
}

/// Best-effort TOML scan: top-level `approval_policy` / `sandbox_mode`
/// string assignments. Not a TOML parser.
pub fn parse_codex_toml_text(path: &Path, text: &str) -> AgentConfig {
    let mut cfg = AgentConfig::new("codex", label_for("codex"));
    cfg.files.push(path.display().to_string());
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some(eq) = line.find('=') else { continue };
        let key = line[..eq].trim();
        let value = line[eq + 1..]
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .split(['"', '\'', '#'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        match key {
            "approval_policy" => cfg.approval_policy = Some(value),
            "sandbox_mode" => cfg.sandbox_mode = Some(value),
            _ => {}
        }
    }
    cfg.mode = Some(format!(
        "approval={}, sandbox={}",
        cfg.approval_policy
            .as_deref()
            .unwrap_or("on-request (default)"),
        cfg.sandbox_mode
            .as_deref()
            .unwrap_or("workspace-write (default)")
    ));
    cfg.notes.push(
        "Codex parsing is best-effort: approval_policy/sandbox_mode from config.toml, prefix_rule entries from rules/*.rules".into(),
    );
    cfg
}

/// Best-effort parse of Codex execpolicy-style rules:
/// `prefix_rule(pattern = ["git", "push"], decision = "prompt")`.
pub fn parse_codex_rules_text(path: &Path, text: &str) -> AgentConfig {
    let mut cfg = AgentConfig::new("codex", label_for("codex"));
    cfg.files.push(path.display().to_string());
    let mut rest = text;
    while let Some(start) = rest.find("prefix_rule") {
        rest = &rest[start + "prefix_rule".len()..];
        let Some(open) = rest.find('(') else { break };
        let Some(close) = rest[open..].find(')') else {
            break;
        };
        let block = &rest[open + 1..open + close];
        rest = &rest[open + close + 1..];
        let Some(pattern) = extract_string_array(block, "pattern") else {
            continue;
        };
        let decision = extract_string_value(block, "decision").unwrap_or_else(|| "allow".into());
        let entry = pattern.join(" ");
        if entry.is_empty() {
            continue;
        }
        match decision.as_str() {
            "allow" => cfg.allow.push(entry),
            "prompt" | "ask" => cfg.ask.push(entry),
            "forbidden" | "deny" => cfg.deny.push(entry),
            _ => {}
        }
    }
    cfg.notes.push(
        "Codex parsing is best-effort: approval_policy/sandbox_mode from config.toml, prefix_rule entries from rules/*.rules".into(),
    );
    cfg
}

fn extract_string_array(block: &str, key: &str) -> Option<Vec<String>> {
    let key_pos = block.find(key)?;
    let after = &block[key_pos + key.len()..];
    let open = after.find('[')?;
    let close = after[open..].find(']')?;
    let inner = &after[open + 1..open + close];
    let mut items = Vec::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' {
            let mut item = String::new();
            for next in chars.by_ref() {
                if next == c {
                    break;
                }
                item.push(next);
            }
            items.push(item);
        }
    }
    Some(items)
}

fn extract_string_value(block: &str, key: &str) -> Option<String> {
    let key_pos = block.find(key)?;
    let after = &block[key_pos + key.len()..];
    let eq = after.find('=')?;
    let after = after[eq + 1..].trim_start();
    let quote = after.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let end = after[1..].find(quote)?;
    Some(after[1..1 + end].to_string())
}

// ---------------------------------------------------------------- Cursor

fn parse_cursor_file(path: &Path) -> Result<Option<AgentConfig>, String> {
    parse_cursor_text(path, &read_file(path)?)
}

/// Best-effort Cursor allowlist extraction. Cursor has stored the agent
/// command allowlist under several settings keys over time, so allowvet
/// walks the JSON and collects string arrays under keys that look like
/// allowlist / denylist / auto-approve settings.
pub fn parse_cursor_text(path: &Path, text: &str) -> Result<Option<AgentConfig>, String> {
    let value = json::parse(text).map_err(|e| format!("{}: invalid JSON: {e}", path.display()))?;
    let mut cfg = AgentConfig::new("cursor", label_for("cursor"));
    cfg.files.push(path.display().to_string());
    // A bare top-level array is treated as an allowlist file.
    if let Value::Array(_) = value {
        cfg.allow = value.string_items();
    } else {
        walk_cursor(&value, &mut cfg);
    }
    if cfg.allow.is_empty() && cfg.deny.is_empty() && cfg.mode.is_none() {
        return Ok(None);
    }
    cfg.notes.push(
        "Cursor parsing is best-effort: allowlist/denylist string arrays under recognizable settings keys; file-tool probes are not governed by the terminal allowlist".into(),
    );
    Ok(Some(cfg))
}

fn walk_cursor(value: &Value, cfg: &mut AgentConfig) {
    match value {
        Value::Object(pairs) => {
            for (key, val) in pairs {
                let k = key.to_ascii_lowercase();
                let is_deny = k.contains("denylist")
                    || k.contains("deny_list")
                    || k.contains("blocklist")
                    || k.contains("blockedcommands");
                let is_allow = k.contains("allowlist")
                    || k.contains("allow_list")
                    || k.contains("allowedcommands")
                    || k.contains("autoapprove")
                    || k.contains("auto_approve")
                    || k.contains("commandallow");
                if is_deny {
                    cfg.deny.extend(val.string_items());
                } else if is_allow {
                    cfg.allow.extend(val.string_items());
                } else if k.contains("autorun") || k.contains("auto_run") {
                    if let Some(s) = val.as_str() {
                        cfg.mode = Some(format!("autoRun={s}"));
                    } else if let Value::Bool(b) = val {
                        cfg.mode = Some(format!("autoRun={b}"));
                    }
                } else {
                    walk_cursor(val, cfg);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_cursor(item, cfg);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn parses_claude_settings() {
        let cfg = parse_claude_text(
            Path::new(".claude/settings.json"),
            r#"{"permissions":{"allow":["Bash(git:*)"],"ask":["Bash(rm:*)"],"deny":["Read(.env)"],"defaultMode":"acceptEdits"}}"#,
        )
        .unwrap();
        assert_eq!(cfg.allow, ["Bash(git:*)"]);
        assert_eq!(cfg.ask, ["Bash(rm:*)"]);
        assert_eq!(cfg.deny, ["Read(.env)"]);
        assert_eq!(cfg.mode.as_deref(), Some("acceptEdits"));
    }

    #[test]
    fn parses_codex_toml_and_rules() {
        let cfg = parse_codex_toml_text(
            Path::new(".codex/config.toml"),
            "approval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n",
        );
        assert_eq!(cfg.approval_policy.as_deref(), Some("on-request"));
        assert_eq!(cfg.sandbox_mode.as_deref(), Some("workspace-write"));

        let cfg = parse_codex_rules_text(
            Path::new(".codex/rules/default.rules"),
            "prefix_rule(pattern = [\"git\", \"status\"], decision = \"allow\")\n\
             prefix_rule(pattern=[\"rm\"], decision=\"forbidden\", justification=\"no\")\n\
             prefix_rule(pattern = [\"git\", \"push\"], decision = \"prompt\")\n",
        );
        assert_eq!(cfg.allow, ["git status"]);
        assert_eq!(cfg.deny, ["rm"]);
        assert_eq!(cfg.ask, ["git push"]);
    }

    #[test]
    fn parses_cursor_allowlist_shapes() {
        let cfg = parse_cursor_text(
            Path::new(".cursor/settings.json"),
            r#"{"cursor.agent.commandAllowlist":["git","npm test"],"cursor.agent.commandDenylist":["rm -rf"]}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.allow, ["git", "npm test"]);
        assert_eq!(cfg.deny, ["rm -rf"]);

        let cfg = parse_cursor_text(Path::new("allowlist.json"), r#"["ls","git status"]"#)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.allow, ["ls", "git status"]);

        // Unrelated JSON is not a Cursor config.
        assert!(
            parse_cursor_text(Path::new("x.json"), r#"{"theme":"dark"}"#)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn invalid_claude_json_is_an_error_not_a_pass() {
        assert!(parse_claude_text(Path::new("settings.json"), "{oops").is_err());
    }
}
