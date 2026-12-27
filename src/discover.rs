//! Config discovery and parsing.
//!
//! Claude Code settings JSON is parsed properly. Codex `config.toml` +
//! `rules/*.rules` and Cursor allowlist JSON are parsed best-effort:
//! schemas there are less stable / less documented, so allowvet extracts
//! the keys it understands and says so in the report notes.

use crate::json::{self, Value};
use crate::lang::t;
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

fn read_file(path: &Path, lang_zh: bool) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| {
        format!(
            "{} {}: {e}",
            t(lang_zh, "cannot read", "无法读取"),
            path.display()
        )
    })
}

/// Scan entry point: a config file, or a directory to auto-discover in.
pub fn discover(path: &Path, lang_zh: bool) -> Result<Vec<AgentConfig>, String> {
    let meta = fs::metadata(path).map_err(|e| {
        format!(
            "{} {}: {e}",
            t(lang_zh, "cannot access", "无法访问"),
            path.display()
        )
    })?;
    if meta.is_file() {
        let cfg = parse_single_file(path, lang_zh)?;
        return Ok(vec![cfg]);
    }
    if !meta.is_dir() {
        return Err(format!(
            "{} {}",
            path.display(),
            t(
                lang_zh,
                "is neither a file nor a directory",
                "既不是文件也不是目录"
            )
        ));
    }
    let mut found = discover_in_dir(path, lang_zh)?;
    if found.is_empty() {
        // Look a few levels down for .claude/.codex/.cursor directories
        // (e.g. scanning a monorepo root or an examples/ folder).
        let mut roots = Vec::new();
        collect_agent_roots(path, 0, &mut roots);
        for root in roots {
            for cfg in discover_in_dir(&root, lang_zh)? {
                merge_into(&mut found, cfg);
            }
        }
    }
    if found.is_empty() {
        return Err(format!(
            "{} {} ({})",
            t(lang_zh, "no agent permission config found under", "在以下路径未找到 agent 权限配置："),
            path.display(),
            t(lang_zh, "looked for .claude/settings*.json, .codex/config.toml, .codex/rules/*.rules, .cursor/*.json", "已查找 .claude/settings*.json、.codex/config.toml、.codex/rules/*.rules、.cursor/*.json")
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
fn discover_in_dir(root: &Path, lang_zh: bool) -> Result<Vec<AgentConfig>, String> {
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
            merge_into(&mut found, parse_claude_file(&file, lang_zh)?);
        }
    }

    // Codex: .codex/config.toml + .codex/rules/*.rules (also bare
    // config.toml / rules/ at the root when they look like Codex files).
    let codex_toml = root.join(".codex").join("config.toml");
    if codex_toml.is_file() {
        merge_into(&mut found, parse_codex_toml(&codex_toml, lang_zh)?);
    } else {
        let bare = root.join("config.toml");
        if bare.is_file() {
            let text = read_file(&bare, lang_zh)?;
            if text.contains("approval_policy") || text.contains("sandbox_mode") {
                merge_into(&mut found, parse_codex_toml_text(&bare, &text, lang_zh));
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
                let text = read_file(&file, lang_zh)?;
                if text.contains("prefix_rule") {
                    merge_into(&mut found, parse_codex_rules_text(&file, &text, lang_zh));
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
            if let Some(cfg) = parse_cursor_file(&file, lang_zh)? {
                merge_into(&mut found, cfg);
            }
        }
    }
    let vscode = root.join(".vscode").join("settings.json");
    if vscode.is_file() {
        let text = read_file(&vscode, lang_zh)?;
        if text.to_ascii_lowercase().contains("cursor") {
            if let Some(cfg) = parse_cursor_text(&vscode, &text, lang_zh)? {
                merge_into(&mut found, cfg);
            }
        }
    }

    Ok(found)
}

fn parse_single_file(path: &Path, lang_zh: bool) -> Result<AgentConfig, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let text = read_file(path, lang_zh)?;
    if name.ends_with(".rules") {
        if !text.contains("prefix_rule") {
            return Err(format!(
                "{}: {}",
                path.display(),
                t(
                    lang_zh,
                    "no prefix_rule entries found; not a recognizable Codex rules file",
                    "未找到 prefix_rule 条目；不是可识别的 Codex 规则文件"
                )
            ));
        }
        return Ok(parse_codex_rules_text(path, &text, lang_zh));
    }
    if name.ends_with(".toml") {
        // A lone .toml with neither key is indistinguishable from an
        // unrelated TOML file (Cargo.toml, …); reporting it as a clean
        // Codex config would be a false pass. Scan the project
        // directory instead, where .codex/config.toml is unambiguous.
        if !text.contains("approval_policy") && !text.contains("sandbox_mode") {
            return Err(format!(
                "{}: {}",
                path.display(),
                t(lang_zh, "no approval_policy/sandbox_mode found; not a recognizable Codex config (scan the project directory instead)", "未找到 approval_policy/sandbox_mode；不是可识别的 Codex 配置（请改为审计项目目录）")
            ));
        }
        return Ok(parse_codex_toml_text(path, &text, lang_zh));
    }
    if name.ends_with(".json") {
        let lower = text.to_ascii_lowercase();
        if lower.contains("\"permissions\"")
            || name.starts_with("settings") && lower.contains("\"allow\"")
        {
            return parse_claude_text(path, &text, lang_zh);
        }
        if let Some(cfg) = parse_cursor_text(path, &text, lang_zh)? {
            return Ok(cfg);
        }
        return Err(format!(
            "{}: {}",
            path.display(),
            t(lang_zh, "JSON file with neither Claude Code \"permissions\" nor a recognizable Cursor allowlist", "JSON 文件既无 Claude Code \"permissions\" 也无可识别的 Cursor 放行规则")
        ));
    }
    Err(format!(
        "{}: {}",
        path.display(),
        t(lang_zh, "unsupported file (expected settings*.json, config.toml, *.rules or a Cursor allowlist JSON)", "不支持的文件（应为 settings*.json、config.toml、*.rules 或 Cursor 放行规则 JSON）")
    ))
}

// ---------------------------------------------------------------- Claude

fn parse_claude_file(path: &Path, lang_zh: bool) -> Result<AgentConfig, String> {
    parse_claude_text(path, &read_file(path, lang_zh)?, lang_zh)
}

pub fn parse_claude_text(path: &Path, text: &str, lang_zh: bool) -> Result<AgentConfig, String> {
    let value = json::parse(text).map_err(|e| {
        format!(
            "{}: {}: {e}",
            path.display(),
            t(lang_zh, "invalid JSON", "JSON 无效")
        )
    })?;
    let mut cfg = AgentConfig::new("claude-code", label_for("claude-code"));
    cfg.files.push(path.display().to_string());
    if !matches!(value, Value::Object(_)) {
        return Err(format!(
            "{}: {}",
            path.display(),
            t(
                lang_zh,
                "Claude Code settings must be a JSON object",
                "Claude Code 设置必须是 JSON 对象"
            )
        ));
    }
    let perms = value.get("permissions").cloned().unwrap_or(Value::Null);
    if perms != Value::Null && !matches!(perms, Value::Object(_)) {
        return Err(format!(
            "{}: {}",
            path.display(),
            t(
                lang_zh,
                "\"permissions\" must be an object with allow/ask/deny arrays",
                "\"permissions\" 必须是含 allow/ask/deny 数组的对象"
            )
        ));
    }
    let source = if perms == Value::Null { &value } else { &perms };
    // A malformed rule list (string instead of array, non-string items)
    // must be an error, never silently read as "no rules, all prompt":
    // that would turn a broken config into a clean exit-0 report.
    for (key, slot) in [
        ("allow", &mut cfg.allow),
        ("ask", &mut cfg.ask),
        ("deny", &mut cfg.deny),
    ] {
        if let Some(v) = source.get(key) {
            let items = v.as_array().ok_or_else(|| {
                format!(
                    "{}: permissions.{key} {}",
                    path.display(),
                    t(lang_zh, "must be an array of strings", "必须是字符串数组")
                )
            })?;
            if items.iter().any(|item| item.as_str().is_none()) {
                return Err(format!(
                    "{}: permissions.{key} must be an array of strings",
                    path.display()
                ));
            }
            *slot = v.string_items();
        }
    }
    if let Some(mode_value) = source.get("defaultMode") {
        let mode = mode_value.as_str().ok_or_else(|| {
            format!(
                "{}: permissions.defaultMode {}",
                path.display(),
                t(lang_zh, "must be a string", "必须是字符串")
            )
        })?;
        cfg.mode = Some(mode.to_string());
        if !matches!(
            mode,
            "default" | "acceptEdits" | "plan" | "bypassPermissions" | "dontAsk"
        ) {
            cfg.notes.push(
                t(
                    lang_zh,
                    "unrecognized defaultMode value; modeled as \"default\" (value not echoed)",
                    "无法识别的 defaultMode 值；按 \"default\" 建模（不回显该值）",
                )
                .into(),
            );
        }
    }
    if cfg.allow.is_empty() && cfg.ask.is_empty() && cfg.deny.is_empty() && cfg.mode.is_none() {
        cfg.notes.push(
            t(
                lang_zh,
                "no permissions.allow/ask/deny rules found; everything prompts by default",
                "未找到 permissions.allow/ask/deny 放行规则；默认一切都会弹窗询问",
            )
            .into(),
        );
    }
    Ok(cfg)
}

// ---------------------------------------------------------------- Codex

fn parse_codex_toml(path: &Path, lang_zh: bool) -> Result<AgentConfig, String> {
    Ok(parse_codex_toml_text(
        path,
        &read_file(path, lang_zh)?,
        lang_zh,
    ))
}

/// Best-effort TOML scan: top-level `approval_policy` / `sandbox_mode`
/// string assignments. Not a TOML parser.
pub fn parse_codex_toml_text(path: &Path, text: &str, lang_zh: bool) -> AgentConfig {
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
        cfg.approval_policy.as_deref().unwrap_or(t(
            lang_zh,
            "on-request (default)",
            "on-request（默认）"
        )),
        cfg.sandbox_mode.as_deref().unwrap_or(t(
            lang_zh,
            "workspace-write (default)",
            "workspace-write（默认）"
        ))
    ));
    if let Some(policy) = &cfg.approval_policy {
        if !matches!(
            policy.as_str(),
            "untrusted" | "on-failure" | "on-request" | "never"
        ) {
            cfg.notes.push(
                t(
                    lang_zh,
                    "unrecognized approval_policy value; modeled as on-request (value not echoed)",
                    "无法识别的 approval_policy 值；按 on-request 建模（不回显该值）",
                )
                .into(),
            );
        }
    }
    if let Some(sandbox) = &cfg.sandbox_mode {
        if !matches!(
            sandbox.as_str(),
            "read-only" | "workspace-write" | "danger-full-access"
        ) {
            cfg.notes.push(
                t(lang_zh, "unrecognized sandbox_mode value; modeled as workspace-write (value not echoed)", "无法识别的 sandbox_mode 值；按 workspace-write 建模（不回显该值）")
                    .into(),
            );
        }
    }
    cfg.notes.push(
        t(lang_zh, "Codex parsing is best-effort: approval_policy/sandbox_mode from config.toml, prefix_rule entries from rules/*.rules", "Codex 为尽力解析：config.toml 的 approval_policy/sandbox_mode 与 rules/*.rules 的 prefix_rule 条目").into(),
    );
    cfg
}

/// Best-effort parse of Codex execpolicy-style rules:
/// `prefix_rule(pattern = ["git", "push"], decision = "prompt")`.
pub fn parse_codex_rules_text(path: &Path, text: &str, lang_zh: bool) -> AgentConfig {
    let mut cfg = AgentConfig::new("codex", label_for("codex"));
    cfg.files.push(path.display().to_string());
    // Commented-out rules are not rules.
    let cleaned = strip_hash_comments(text);
    let mut rest = cleaned.as_str();
    while let Some(start) = rest.find("prefix_rule") {
        rest = &rest[start + "prefix_rule".len()..];
        let Some(open) = rest.find('(') else { break };
        // Match the closing paren respecting strings and nesting, so a
        // justification like "ask (always)" cannot truncate the rule
        // before its decision and flip prompt -> allow.
        let Some(close) = matching_paren(&rest[open..]) else {
            cfg.notes.push(
                t(
                    lang_zh,
                    "a prefix_rule entry could not be parsed and was ignored",
                    "一条 prefix_rule 无法解析，已忽略",
                )
                .into(),
            );
            break;
        };
        let block = &rest[open + 1..open + close];
        rest = &rest[open + close + 1..];
        let Some(pattern) = extract_string_array(block, "pattern") else {
            cfg.notes.push(
                t(
                    lang_zh,
                    "a prefix_rule entry without a pattern array was ignored",
                    "一条 prefix_rule 缺少 pattern 数组，已忽略",
                )
                .into(),
            );
            continue;
        };
        // execpolicy's default decision is allow when omitted.
        let decision = extract_string_value(block, "decision").unwrap_or_else(|| "allow".into());
        let entry = pattern.join(" ");
        if entry.is_empty() {
            continue;
        }
        match decision.as_str() {
            "allow" => cfg.allow.push(entry),
            "prompt" | "ask" => cfg.ask.push(entry),
            "forbidden" | "deny" => cfg.deny.push(entry),
            _ => {
                // Unknown decision: never silently drop the rule (that
                // reads as clean); model it as prompt and say so.
                cfg.ask.push(entry);
                cfg.notes.push(
                    t(
                        lang_zh,
                        "a prefix_rule has an unrecognized decision; modeled as prompt",
                        "一条 prefix_rule 的 decision 无法识别；按 prompt 建模",
                    )
                    .into(),
                );
            }
        }
    }
    cfg.notes.push(
        t(lang_zh, "Codex parsing is best-effort: approval_policy/sandbox_mode from config.toml, prefix_rule entries from rules/*.rules", "Codex 为尽力解析：config.toml 的 approval_policy/sandbox_mode 与 rules/*.rules 的 prefix_rule 条目").into(),
    );
    cfg
}

/// Remove `#` comments outside string literals (Starlark-style rules).
fn strip_hash_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                out.push(c);
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                out.push(c);
            }
            None if c == '#' => {
                for next in chars.by_ref() {
                    if next == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            None => out.push(c),
        }
    }
    out
}

/// Byte index of the `)` matching the `(` at position 0, respecting
/// string literals and nested parentheses.
fn matching_paren(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '(' => depth += 1,
            None if c == ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            None => {}
        }
    }
    None
}

/// Byte index just after `key =` for a `key = value` pair, requiring a
/// word boundary so `justification = "pattern …"` cannot pose as the
/// pattern key.
fn find_key(block: &str, key: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(pos) = block[from..].find(key) {
        let start = from + pos;
        let before_ok = start == 0
            || !block[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after = &block[start + key.len()..];
        let after_trimmed = after.trim_start();
        if before_ok && after_trimmed.starts_with('=') {
            return Some(block.len() - after_trimmed.len() + 1);
        }
        from = start + key.len();
    }
    None
}

fn extract_string_array(block: &str, key: &str) -> Option<Vec<String>> {
    let after = &block[find_key(block, key)?..];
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
    let after = block[find_key(block, key)?..].trim_start();
    let quote = after.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let end = after[1..].find(quote)?;
    Some(after[1..1 + end].to_string())
}

// ---------------------------------------------------------------- Cursor

fn parse_cursor_file(path: &Path, lang_zh: bool) -> Result<Option<AgentConfig>, String> {
    parse_cursor_text(path, &read_file(path, lang_zh)?, lang_zh)
}

/// Best-effort Cursor allowlist extraction. Cursor has stored the agent
/// command allowlist under several settings keys over time, so allowvet
/// walks the JSON and collects string arrays under keys that look like
/// allowlist / denylist / auto-approve settings.
pub fn parse_cursor_text(
    path: &Path,
    text: &str,
    lang_zh: bool,
) -> Result<Option<AgentConfig>, String> {
    // Cursor/VS Code settings are JSONC in practice: tolerate comments
    // and trailing commas instead of failing the whole scan.
    let value = json::parse(&strip_jsonc(text)).map_err(|e| {
        format!(
            "{}: {}: {e}",
            path.display(),
            t(lang_zh, "invalid JSON", "JSON 无效")
        )
    })?;
    let mut cfg = AgentConfig::new("cursor", label_for("cursor"));
    cfg.files.push(path.display().to_string());
    // A bare top-level array is treated as an allowlist file.
    if let Value::Array(_) = value {
        cfg.allow = value.string_items();
    } else {
        walk_cursor(&value, &mut cfg, lang_zh).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if cfg.allow.is_empty() && cfg.deny.is_empty() && cfg.mode.is_none() {
        return Ok(None);
    }
    cfg.notes.push(
        t(lang_zh, "Cursor parsing is best-effort: allowlist/denylist string arrays under recognizable settings keys; file-tool probes are not governed by the terminal allowlist", "Cursor 为尽力解析：可识别设置键下的 allowlist/denylist 字符串数组；文件工具探针不受终端放行规则管辖").into(),
    );
    Ok(Some(cfg))
}

fn walk_cursor(value: &Value, cfg: &mut AgentConfig, lang_zh: bool) -> Result<(), String> {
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
                    cfg.deny.extend(cursor_entries(val, lang_zh)?);
                } else if is_allow {
                    cfg.allow.extend(cursor_entries(val, lang_zh)?);
                } else if k.contains("autorun") || k.contains("auto_run") {
                    if let Some(s) = val.as_str() {
                        cfg.mode = Some(format!("autoRun={s}"));
                    } else if let Value::Bool(b) = val {
                        cfg.mode = Some(format!("autoRun={b}"));
                    }
                } else {
                    walk_cursor(val, cfg, lang_zh)?;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_cursor(item, cfg, lang_zh)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Allowlist/denylist values: an array of strings (objects with a
/// command/pattern string are also accepted), or a single string. Any
/// other shape is an error rather than a silently dropped allowlist —
/// dropping it could turn a permissive config into a clean report.
fn cursor_entries(val: &Value, lang_zh: bool) -> Result<Vec<String>, String> {
    match val {
        Value::Str(s) => Ok(vec![s.clone()]),
        Value::Array(items) => {
            let mut out = Vec::new();
            for item in items {
                if let Some(s) = item.as_str() {
                    out.push(s.to_string());
                } else if let Some(s) = ["command", "pattern", "name"]
                    .iter()
                    .find_map(|k| item.get(k).and_then(Value::as_str))
                {
                    out.push(s.to_string());
                } else {
                    return Err(t(
                        lang_zh,
                        "Cursor allowlist/denylist entries must be strings",
                        "Cursor allowlist/denylist 条目必须是字符串",
                    )
                    .into());
                }
            }
            Ok(out)
        }
        _ => Err(t(
            lang_zh,
            "Cursor allowlist/denylist must be an array of strings",
            "Cursor allowlist/denylist 必须是字符串数组",
        )
        .into()),
    }
}

/// Strip JSONC comments and trailing commas, respecting strings.
fn strip_jsonc(text: &str) -> String {
    let mut no_comments = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    while let Some(c) = chars.next() {
        if in_string {
            no_comments.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                no_comments.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                for next in chars.by_ref() {
                    if next == '\n' {
                        no_comments.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = '\0';
                for next in chars.by_ref() {
                    if prev == '*' && next == '/' {
                        break;
                    }
                    if next == '\n' {
                        no_comments.push('\n');
                    }
                    prev = next;
                }
                no_comments.push(' ');
            }
            _ => no_comments.push(c),
        }
    }
    // Trailing commas: a comma whose next non-whitespace char closes an
    // array/object, outside strings.
    let bytes: Vec<char> = no_comments.chars().collect();
    let mut out = String::with_capacity(no_comments.len());
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in bytes.iter().enumerate() {
        if in_string {
            out.push(*c);
            if escaped {
                escaped = false;
            } else if *c == '\\' {
                escaped = true;
            } else if *c == '"' {
                in_string = false;
            }
            continue;
        }
        if *c == '"' {
            in_string = true;
            out.push(*c);
        } else if *c == ','
            && bytes[i + 1..]
                .iter()
                .find(|next| !next.is_whitespace())
                .is_some_and(|next| *next == ']' || *next == '}')
        {
            // drop trailing comma
        } else {
            out.push(*c);
        }
    }
    out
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
            false,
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
            false,
        );
        assert_eq!(cfg.approval_policy.as_deref(), Some("on-request"));
        assert_eq!(cfg.sandbox_mode.as_deref(), Some("workspace-write"));

        let cfg = parse_codex_rules_text(
            Path::new(".codex/rules/default.rules"),
            "prefix_rule(pattern = [\"git\", \"status\"], decision = \"allow\")\n\
             prefix_rule(pattern=[\"rm\"], decision=\"forbidden\", justification=\"no\")\n\
             prefix_rule(pattern = [\"git\", \"push\"], decision = \"prompt\")\n",
            false,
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
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.allow, ["git", "npm test"]);
        assert_eq!(cfg.deny, ["rm -rf"]);

        let cfg = parse_cursor_text(Path::new("allowlist.json"), r#"["ls","git status"]"#, false)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.allow, ["ls", "git status"]);

        // Unrelated JSON is not a Cursor config.
        assert!(
            parse_cursor_text(Path::new("x.json"), r#"{"theme":"dark"}"#, false)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn malformed_claude_permissions_are_errors_not_clean() {
        for text in [
            r#"{"permissions":{"allow":"Bash(*)"}}"#,
            r#"{"permissions":{"allow":[123]}}"#,
            r#"{"permissions":"Bash(*)"}"#,
            r#"{"permissions":{"defaultMode":123}}"#,
            r#"["Bash(*)"]"#,
        ] {
            assert!(
                parse_claude_text(Path::new("settings.json"), text, false).is_err(),
                "must error: {text}"
            );
        }
    }

    #[test]
    fn codex_rules_comments_parens_and_unknown_decision() {
        let cfg = parse_codex_rules_text(
            Path::new(".codex/rules/default.rules"),
            "# prefix_rule(pattern=[\"rm\"], decision=\"allow\")\n\
             prefix_rule(pattern=[\"git\", \"push\"], justification=\"ask (always)\", decision=\"prompt\")\n\
             prefix_rule(pattern=[\"curl\"], decision=\"allowed\")\n",
            false,
        );
        assert!(
            cfg.allow.is_empty(),
            "commented rule leaked: {:?}",
            cfg.allow
        );
        assert_eq!(cfg.ask, ["git push", "curl"]);
    }

    #[test]
    fn cursor_jsonc_and_string_allowlist() {
        let cfg = parse_cursor_text(
            Path::new(".cursor/settings.json"),
            "{\n// comment\n\"cursor.agent.commandAllowlist\": \"git\",\n\"cursor.agent.commandDenylist\": [\"rm -rf\",],\n}",
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.allow, ["git"]);
        assert_eq!(cfg.deny, ["rm -rf"]);
        // Malformed allowlist shape errors instead of dropping silently.
        assert!(parse_cursor_text(
            Path::new(".cursor/settings.json"),
            r#"{"cursor.agent.commandAllowlist":123}"#,
            false,
        )
        .is_err());
    }

    #[test]
    fn invalid_claude_json_is_an_error_not_a_pass() {
        assert!(parse_claude_text(Path::new("settings.json"), "{oops", false).is_err());
    }
}
