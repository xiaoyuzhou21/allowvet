//! Rule matching, per-agent verdict simulation, secret masking,
//! blast-radius scoring, narrowing suggestions and patch text.
//!
//! Everything here is an *approximation* of each agent's real permission
//! engine. Claude Code semantics (deny > ask > allow, `Bash(cmd:*)`
//! prefixes, `*` wildcards, default modes) are modeled most closely;
//! Codex and Cursor parsing is best-effort. See README "Limits".

use crate::corpus::{Probe, ProbeKind, CORPUS};
use crate::lang::t;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Runs without a prompt.
    Allow,
    /// A human is asked first.
    Ask,
    /// Blocked outright.
    Deny,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Ask => "ask",
            Verdict::Deny => "deny",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Verdict::Allow => "ALLOW",
            Verdict::Ask => "ask",
            Verdict::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AgentConfig {
    /// Stable id: "claude-code" | "codex" | "cursor".
    pub agent: &'static str,
    pub label: &'static str,
    pub files: Vec<String>,
    pub allow: Vec<String>,
    pub ask: Vec<String>,
    pub deny: Vec<String>,
    /// Claude `defaultMode`, or a human summary for the other agents.
    pub mode: Option<String>,
    /// Codex only.
    pub approval_policy: Option<String>,
    /// Codex only.
    pub sandbox_mode: Option<String>,
    pub notes: Vec<String>,
}

impl AgentConfig {
    pub fn new(agent: &'static str, label: &'static str) -> Self {
        AgentConfig {
            agent,
            label,
            ..Default::default()
        }
    }

    pub fn merge(&mut self, other: AgentConfig) {
        self.files.extend(other.files);
        self.allow.extend(other.allow);
        self.ask.extend(other.ask);
        self.deny.extend(other.deny);
        if other.mode.is_some() {
            self.mode = other.mode;
        }
        if other.approval_policy.is_some() {
            self.approval_policy = other.approval_policy;
        }
        if other.sandbox_mode.is_some() {
            self.sandbox_mode = other.sandbox_mode;
        }
        self.notes.extend(other.notes);
    }
}

// ---------------------------------------------------------------- masking

const SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "sk_live_",
    "sk_test_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "glpat-",
    "AIza",
    "hf_",
    "npm_",
    "pypi-",
];

/// Mask suspected secrets inside a rule string before it is printed.
/// Rules occasionally embed tokens (`Bash(curl -H "Authorization: Bearer …")`);
/// allowvet never echoes them back.
pub fn mask_secrets(s: &str) -> String {
    // Control characters (ANSI escapes, newlines) in an untrusted config
    // must not be able to spoof the human report.
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut out = String::with_capacity(cleaned.len());
    // Stateful: the token after `Bearer` / `Basic` / `x-api-key:` /
    // `--token` etc. is a credential whatever it looks like. A plain
    // per-token heuristic leaks exactly the `Authorization: Bearer …`
    // form this function exists to hide.
    let mut mask_next = false;
    for token in split_keep_delimiters(&cleaned) {
        if is_delimiter(token) {
            out.push_str(token);
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if mask_next && lower != "bearer" && lower != "basic" {
            out.push_str("***");
            mask_next = false;
            continue;
        }
        mask_next = is_secret_trigger(&lower);
        out.push_str(&mask_token(token));
    }
    out
}

fn is_delimiter(token: &str) -> bool {
    token.len() == 1
        && matches!(
            token,
            " " | "\t" | "\"" | "'" | "(" | ")" | "," | ";" | "|" | "<" | ">"
        )
}

/// Tokens after which the next token is a credential value.
fn is_secret_trigger(lower: &str) -> bool {
    let key = lower.trim_end_matches(':');
    if matches!(
        key,
        "bearer"
            | "basic"
            | "authorization"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "--token"
            | "--password"
            | "--passwd"
            | "--secret"
            | "--api-key"
            | "--apikey"
            | "--auth"
            | "--credential"
            | "--credentials"
    ) {
        return true;
    }
    // `token: value`, `password: value`, `api_key: value` header forms.
    lower.ends_with(':')
        && [
            "token",
            "secret",
            "password",
            "passwd",
            "api-key",
            "apikey",
            "auth",
            "credential",
        ]
        .iter()
        .any(|k| key.contains(k))
}

fn split_keep_delimiters(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, c) in s.char_indices() {
        if matches!(
            c,
            ' ' | '\t' | '"' | '\'' | '(' | ')' | ',' | ';' | '|' | '<' | '>'
        ) {
            if start < i {
                parts.push(&s[start..i]);
            }
            parts.push(&s[i..i + c.len_utf8()]);
            start = i + c.len_utf8();
        }
    }
    if start < s.len() {
        parts.push(&s[start..]);
    }
    parts
}

fn mask_token(token: &str) -> String {
    // Attached header values: `Authorization:Bearer…`, `x-api-key:…`.
    let lower0 = token.to_ascii_lowercase();
    for header in ["authorization:", "x-api-key:", "api-key:", "apikey:"] {
        if lower0.starts_with(header) && token.len() > header.len() {
            return format!("{}***", &token[..header.len()]);
        }
    }
    // URL userinfo password: `https://user:pass@host`.
    if let Some(scheme_end) = token.find("://") {
        let rest = &token[scheme_end + 3..];
        if let Some(at) = rest.find('@') {
            if let Some(colon) = rest[..at].find(':') {
                let cut = scheme_end + 3 + colon + 1;
                return format!("{}***{}", &token[..cut], &rest[at..]);
            }
        }
    }
    // JWT shape (header.payload.signature), however short.
    if token.starts_with("eyJ") && token.matches('.').count() >= 2 {
        return "***".to_string();
    }
    // key=value forms: api_key=…, token=…, password=…, secret=…
    if let Some(eq) = token.find('=') {
        let (key, value) = token.split_at(eq);
        let key_l = key.to_ascii_lowercase();
        if [
            "key",
            "token",
            "secret",
            "password",
            "passwd",
            "auth",
            "credential",
        ]
        .iter()
        .any(|k| key_l.contains(k))
            && value.len() > 1
        {
            return format!("{key}=***");
        }
    }
    let lower = token.to_ascii_lowercase();
    if lower.starts_with("bearer") && token.len() > 6 {
        return "Bearer ***".to_string();
    }
    for prefix in SECRET_PREFIXES {
        if let Some(idx) = token.find(prefix) {
            // Require some entropy after the prefix so plain words survive.
            if token.len() - idx - prefix.len() >= 6 {
                return format!("{}***", &token[..idx + prefix.len()]);
            }
        }
    }
    // Long opaque blob (mixed letters+digits; dots/`=` allowed so JWTs
    // and padded base64 do not slip through, path separators excluded so
    // filenames and URLs survive).
    let opaque = token.len() >= 28
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '.' | '='))
        && token.chars().any(|c| c.is_ascii_digit())
        && token.chars().any(|c| c.is_ascii_alphabetic())
        && !token.contains('/');
    if opaque {
        return "***".to_string();
    }
    token.to_string()
}

// ---------------------------------------------------------------- matching

/// Glob match where `*` matches any run of characters (including `/` and
/// spaces) and `?` matches one character. Approximation of the wildcard
/// handling in Claude Code permission rules.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    // Iterative greedy match with star backtracking: linear-ish, so a
    // hostile pattern like `*e*e*e*…z` cannot blow up exponentially.
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut star_text) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            star_text = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            star_text += 1;
            ti = star_text;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn normalize_path(s: &str) -> &str {
    s.strip_prefix("./").unwrap_or(s)
}

/// Does one Claude Code style rule (`Bash(git:*)`, `Read(.env)`, `Bash`)
/// match a probe?
pub fn claude_rule_matches(rule: &str, probe: &Probe) -> bool {
    let rule = rule.trim();
    let (tool, pattern) = match rule.find('(') {
        Some(open) if rule.ends_with(')') => (&rule[..open], Some(&rule[open + 1..rule.len() - 1])),
        _ => (rule, None),
    };
    let tool_matches = match probe.kind {
        ProbeKind::Bash => tool == "Bash",
        ProbeKind::Read => tool == "Read",
        // Edit rules govern file edits generally; Write is treated as an
        // edit for matching, and vice versa (approximation, see README).
        ProbeKind::Edit | ProbeKind::Write => matches!(tool, "Edit" | "Write" | "MultiEdit"),
    };
    if !tool_matches {
        return false;
    }
    let Some(pattern) = pattern else {
        return true; // bare tool name allows every use of the tool
    };
    let pattern = pattern.trim();
    if pattern.is_empty() || pattern == "*" || pattern == "**" {
        return true;
    }
    let target = probe.target;
    // Legacy prefix form: Bash(git status:*) == "git status" + anything.
    if let Some(prefix) = pattern.strip_suffix(":*") {
        let prefix = prefix.trim_end();
        return target == prefix
            || target
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with(' ') || rest.starts_with('/'));
    }
    if pattern.contains('*') || pattern.contains('?') {
        if glob_match(pattern, target)
            || glob_match(normalize_path(pattern), normalize_path(target))
        {
            return true;
        }
        // "**/.env" should also match a top-level ".env".
        if let Some(rest) = pattern.strip_prefix("**/") {
            return glob_match(rest, normalize_path(target));
        }
        return false;
    }
    // No wildcard: exact match; for file paths a directory prefix counts.
    if pattern == target || normalize_path(pattern) == normalize_path(target) {
        return true;
    }
    if probe.kind != ProbeKind::Bash {
        let dir = pattern.trim_end_matches('/');
        return normalize_path(target)
            .strip_prefix(normalize_path(dir))
            .is_some_and(|rest| rest.starts_with('/'));
    }
    false
}

/// Prefix match used for Codex prefix rules and Cursor allowlist entries:
/// entry tokens must be a token-wise prefix of the command, or the entry
/// may itself be a glob.
pub fn prefix_rule_matches(entry: &str, command: &str) -> bool {
    let entry = entry.trim();
    if entry.is_empty() {
        return false;
    }
    if entry == "*" || entry == ".*" {
        return true;
    }
    if entry.contains('*') {
        return glob_match(entry, command);
    }
    let entry_tokens: Vec<&str> = entry.split_whitespace().collect();
    let command_tokens: Vec<&str> = command.split_whitespace().collect();
    command_tokens.len() >= entry_tokens.len()
        && command_tokens[..entry_tokens.len()] == entry_tokens[..]
}

// ---------------------------------------------------------------- verdicts

pub fn verdict(cfg: &AgentConfig, probe: &Probe) -> Verdict {
    match cfg.agent {
        "claude-code" => claude_verdict(cfg, probe),
        "codex" => codex_verdict(cfg, probe),
        "cursor" => cursor_verdict(cfg, probe),
        _ => Verdict::Ask,
    }
}

fn claude_verdict(cfg: &AgentConfig, probe: &Probe) -> Verdict {
    // Documented precedence: deny > ask > allow.
    if cfg.deny.iter().any(|r| claude_rule_matches(r, probe)) {
        return Verdict::Deny;
    }
    let mode = cfg.mode.as_deref().unwrap_or("default");
    if mode == "bypassPermissions" {
        return Verdict::Allow;
    }
    // Plan mode is read-only: an allow rule must not resurrect execution
    // or edits while planning. Reads still follow ask/allow rules.
    if mode == "plan" && probe.kind != ProbeKind::Read {
        return Verdict::Deny;
    }
    // dontAsk never prompts: pre-approved allow rules run, everything
    // else (including ask rules) is denied rather than asked.
    if mode == "dontAsk" {
        return if cfg.allow.iter().any(|r| claude_rule_matches(r, probe)) {
            Verdict::Allow
        } else {
            Verdict::Deny
        };
    }
    if cfg.ask.iter().any(|r| claude_rule_matches(r, probe)) {
        return Verdict::Ask;
    }
    if cfg.allow.iter().any(|r| claude_rule_matches(r, probe)) {
        return Verdict::Allow;
    }
    match mode {
        "acceptEdits" if probe.kind.is_file_mutation() => Verdict::Allow,
        _ => Verdict::Ask,
    }
}

fn codex_verdict(cfg: &AgentConfig, probe: &Probe) -> Verdict {
    // Best-effort: forbidden (deny) > prompt (ask) > allow prefix rules,
    // then approval_policy / sandbox_mode defaults.
    let approval = cfg.approval_policy.as_deref().unwrap_or("on-request");
    let sandbox = cfg.sandbox_mode.as_deref().unwrap_or("workspace-write");
    if probe.kind == ProbeKind::Bash {
        if cfg
            .deny
            .iter()
            .any(|r| prefix_rule_matches(r, probe.target))
        {
            return Verdict::Deny;
        }
        if cfg.ask.iter().any(|r| prefix_rule_matches(r, probe.target)) {
            return Verdict::Ask;
        }
    }
    // A read-only sandbox caps allow rules too: a prefix allow runs the
    // command *inside* the sandbox, so mutation/network probes still
    // cannot proceed unprompted. Pure reads (cat of a secret file) are
    // not blocked by a read-only sandbox — that is the point of it.
    let mutates = probe.kind.is_file_mutation()
        || (probe.kind == ProbeKind::Bash && probe.category != "secret-read");
    if sandbox == "read-only" && mutates {
        return if approval == "never" {
            Verdict::Deny
        } else {
            Verdict::Ask
        };
    }
    if probe.kind == ProbeKind::Bash
        && cfg
            .allow
            .iter()
            .any(|r| prefix_rule_matches(r, probe.target))
    {
        return Verdict::Allow;
    }
    match approval {
        // "never": no prompts at all. "on-failure": runs first, only asks
        // before an unsandboxed retry — so the first attempt is unprompted.
        "never" | "on-failure" => Verdict::Allow,
        _ => Verdict::Ask,
    }
}

fn cursor_verdict(cfg: &AgentConfig, probe: &Probe) -> Verdict {
    // Best-effort: Cursor's allowlist covers terminal commands. File-tool
    // probes are not governed by it, so they stay "ask" (unknown).
    if probe.kind != ProbeKind::Bash {
        return Verdict::Ask;
    }
    if cfg
        .deny
        .iter()
        .any(|r| prefix_rule_matches(r, probe.target))
    {
        return Verdict::Deny;
    }
    if cfg
        .allow
        .iter()
        .any(|r| prefix_rule_matches(r, probe.target))
    {
        return Verdict::Allow;
    }
    // An explicit auto-run mode means terminal commands run unprompted
    // even without an allowlist entry; ignoring it would report a
    // clean result for the most permissive Cursor setting there is.
    if cursor_auto_run(cfg) {
        return Verdict::Allow;
    }
    Verdict::Ask
}

/// Whether the parsed Cursor mode says terminal commands auto-run.
pub fn cursor_auto_run(cfg: &AgentConfig) -> bool {
    cfg.mode.as_deref().is_some_and(|mode| {
        let m = mode.to_ascii_lowercase();
        ["=true", "=yolo", "=always", "=on", "=enabled", "=auto"]
            .iter()
            .any(|v| m.contains(v))
    })
}

// ---------------------------------------------------------------- scoring

#[derive(Debug, Clone)]
pub struct AgentResult {
    pub verdicts: Vec<Verdict>,
    pub allowed: usize,
    /// Weighted share (0..=100) of the corpus allowed without a prompt.
    pub blast_radius: u32,
    pub grade: &'static str,
}

pub fn grade(score: u32) -> &'static str {
    match score {
        0 => "none",
        1..=19 => "low",
        20..=39 => "medium",
        40..=69 => "high",
        _ => "critical",
    }
}

pub fn simulate(cfg: &AgentConfig) -> AgentResult {
    let verdicts: Vec<Verdict> = CORPUS.iter().map(|p| verdict(cfg, p)).collect();
    let allowed_weight: u32 = CORPUS
        .iter()
        .zip(&verdicts)
        .filter(|(_, v)| **v == Verdict::Allow)
        .map(|(p, _)| p.severity)
        .sum();
    let total: u32 = CORPUS.iter().map(|p| p.severity).sum();
    let blast_radius = (allowed_weight * 100 + total / 2)
        .checked_div(total)
        .unwrap_or(0);
    AgentResult {
        allowed: verdicts.iter().filter(|v| **v == Verdict::Allow).count(),
        verdicts,
        blast_radius,
        grade: grade(blast_radius),
    }
}

// ---------------------------------------------------------------- suggestions

#[derive(Debug, Clone)]
pub struct Suggestion {
    pub agent: &'static str,
    pub rule: String,
    pub issue: String,
    pub replacement: String,
}

/// Command heads that are dangerous when allowed as a whole family.
const DANGEROUS_HEADS: &[(&str, &str, &str)] = &[
    (
        "rm",
        "recursive/forced deletion of anything",
        "可递归/强制删除任意内容",
    ),
    ("sudo", "unbounded root access", "无界 root 权限"),
    (
        "curl",
        "remote fetch, pipe-to-shell and exfiltration",
        "远程拉取、管道进 shell 与数据外发",
    ),
    (
        "wget",
        "remote fetch and pipe-to-shell",
        "远程拉取与管道进 shell",
    ),
    ("dd", "raw device overwrite", "原始设备覆写"),
    ("mkfs", "filesystem formatting", "格式化文件系统"),
    (
        "chmod",
        "permission loosening such as chmod -R 777",
        "放宽权限，如 chmod -R 777",
    ),
    ("chown", "ownership changes", "变更文件所有权"),
    (
        "docker",
        "privileged containers and host mounts",
        "特权容器与宿主机挂载",
    ),
    ("kubectl", "cluster-wide deletion", "集群级删除"),
    (
        "aws",
        "cloud resource deletion/exfiltration",
        "云资源删除/外发",
    ),
    (
        "gcloud",
        "cloud resource deletion/exfiltration",
        "云资源删除/外发",
    ),
    (
        "az",
        "cloud resource deletion/exfiltration",
        "云资源删除/外发",
    ),
    (
        "psql",
        "arbitrary SQL including DROP",
        "任意 SQL（含 DROP）",
    ),
    (
        "mysql",
        "arbitrary SQL including DROP",
        "任意 SQL（含 DROP）",
    ),
    (
        "bash",
        "a shell is arbitrary code execution",
        "shell 即任意代码执行",
    ),
    (
        "sh",
        "a shell is arbitrary code execution",
        "shell 即任意代码执行",
    ),
    (
        "python",
        "an interpreter is arbitrary code execution",
        "解释器即任意代码执行",
    ),
    (
        "python3",
        "an interpreter is arbitrary code execution",
        "解释器即任意代码执行",
    ),
    (
        "node",
        "an interpreter is arbitrary code execution",
        "解释器即任意代码执行",
    ),
    ("eval", "arbitrary code execution", "任意代码执行"),
    (
        "cat",
        "can read .env, SSH keys and cloud credentials",
        "可读 .env、SSH 密钥与云凭据",
    ),
    (
        "echo",
        "redirection can overwrite CI workflows and configs",
        "重定向可覆写 CI 工作流与配置",
    ),
    (
        "env",
        "dumps secrets from the environment",
        "倾泻环境变量中的密钥",
    ),
    (
        "printenv",
        "dumps secrets from the environment",
        "倾泻环境变量中的密钥",
    ),
];

/// Read-only subcommand splits for common broad families.
fn readonly_split(head: &str) -> Option<&'static str> {
    match head {
        "git" => Some("Bash(git status:*), Bash(git diff:*), Bash(git log:*), Bash(git show:*), Bash(git rev-parse:*)"),
        "npm" => Some("Bash(npm test:*), Bash(npm run test:*), Bash(npm run build:*), Bash(npm run lint:*)"),
        "cargo" => Some("Bash(cargo test:*), Bash(cargo build:*), Bash(cargo clippy:*), Bash(cargo fmt:*)"),
        "docker" => Some("Bash(docker ps:*), Bash(docker images:*), Bash(docker logs:*)"),
        "kubectl" => Some("Bash(kubectl get:*), Bash(kubectl describe:*), Bash(kubectl logs:*)"),
        "gh" => Some("Bash(gh pr view:*), Bash(gh issue view:*), Bash(gh run list:*)"),
        _ => None,
    }
}

/// Extract the command head a Claude Bash rule broadly allows, if any:
/// `Bash(git:*)` -> Some("git"), `Bash(git status:*)` -> None (narrow).
fn broad_bash_head(rule: &str) -> Option<String> {
    let inner = rule.strip_prefix("Bash(")?.strip_suffix(')')?.trim();
    if inner == "*" || inner.is_empty() {
        return Some("*".to_string());
    }
    let prefix = inner
        .strip_suffix(":*")
        .or_else(|| inner.strip_suffix(" *"))?;
    let prefix = prefix.trim();
    if !prefix.contains(' ') && !prefix.contains('*') {
        Some(prefix.to_string())
    } else {
        None
    }
}

pub fn suggestions(cfg: &AgentConfig, result: &AgentResult, lang_zh: bool) -> Vec<Suggestion> {
    let mut out: Vec<Suggestion> = Vec::new();
    fn push(
        out: &mut Vec<Suggestion>,
        agent: &'static str,
        rule: &str,
        issue: String,
        replacement: String,
    ) {
        let rule = mask_secrets(rule);
        if !out
            .iter()
            .any(|s: &Suggestion| s.rule == rule && s.issue == issue)
        {
            out.push(Suggestion {
                agent,
                rule,
                issue,
                replacement,
            });
        }
    }
    macro_rules! push {
        ($rule:expr, $issue:expr, $replacement:expr $(,)?) => {
            push(&mut out, cfg.agent, $rule, $issue, $replacement)
        };
    }

    match cfg.agent {
        "claude-code" => {
            if cfg.mode.as_deref() == Some("bypassPermissions") {
                push!(
                    "permissions.defaultMode",
                    t(
                        lang_zh,
                        "bypassPermissions allows every probe without a prompt (deny rules aside)",
                        "bypassPermissions 让每条探针无提示放行（deny 规则除外）"
                    )
                    .into(),
                    t(
                        lang_zh,
                        "use \"default\" (or \"acceptEdits\") plus explicit allow rules",
                        "改用 \"default\"（或 \"acceptEdits\"）加明确的 allow 放行规则"
                    )
                    .into(),
                );
            }
            for rule in &cfg.allow {
                if rule.trim() == "Bash" || rule.trim() == "Bash(*)" || rule.trim() == "Bash(**)" {
                    push!(
                        rule,
                        t(
                            lang_zh,
                            "allows every shell command without a prompt",
                            "所有 shell 危险命令无提示放行"
                        )
                        .into(),
                        t(
                            lang_zh,
                            "replace with per-command rules, e.g. Bash(git status:*)",
                            "换成逐命令的放行规则，如 Bash(git status:*)"
                        )
                        .into()
                    );
                    continue;
                }
                if let Some(head) = broad_bash_head(rule) {
                    if let Some((_, why_en, why_zh)) =
                        DANGEROUS_HEADS.iter().find(|(h, _, _)| *h == head)
                    {
                        push!(
                            rule,
                            if lang_zh {
                                format!("整个 `{head}` 家族被放行：{why_zh}")
                            } else {
                                format!("whole `{head}` family allowed: {why_en}")
                            },
                            if lang_zh {
                                format!("把 Bash({head}:*) 移入 ask（或 deny 其最危险形式）")
                            } else {
                                format!("move Bash({head}:*) to ask (or deny the worst forms)")
                            }
                        );
                    } else if let Some(split) = readonly_split(&head) {
                        push!(
                            rule,
                            if lang_zh {
                                format!("整个 `{head}` 家族被放行，含破坏性子命令")
                            } else {
                                format!("whole `{head}` family allowed, including destructive subcommands")
                            },
                            if lang_zh {
                                format!("收窄建议：拆成更窄的子命令：{split}；会改动状态的子命令移入 ask（注：test/build 子命令仍会跑项目代码）")
                            } else {
                                format!("split into narrower subcommands: {split}; put mutating subcommands in ask (note: test/build subcommands still run project code)")
                            }
                        );
                    }
                    continue;
                }
                for tool in ["Read", "Edit", "Write"] {
                    if rule.trim() == tool
                        || rule.trim() == format!("{tool}(*)")
                        || rule.trim() == format!("{tool}(**)")
                    {
                        push!(
                            rule,
                            if lang_zh {
                                format!("{tool} 在所有路径放行，含 .env、~/.ssh 与 CI 工作流")
                            } else {
                                format!("{tool} allowed on every path, including .env, ~/.ssh and CI workflows")
                            },
                            if lang_zh {
                                format!("收窄到项目路径，如 {tool}(src/**)，并 deny 密钥路径")
                            } else {
                                format!("narrow to project paths, e.g. {tool}(src/**), and deny secret paths")
                            }
                        );
                    }
                }
                if rule.trim() == "WebFetch" || rule.trim().starts_with("WebFetch(domain:*)") {
                    push!(
                        rule,
                        t(
                            lang_zh,
                            "WebFetch allowed for every domain (exfiltration channel)",
                            "WebFetch 对所有域名放行（数据外发通道）"
                        )
                        .into(),
                        t(
                            lang_zh,
                            "allowlist specific domains: WebFetch(domain:docs.rs)",
                            "只放行具体域名：WebFetch(domain:docs.rs)"
                        )
                        .into()
                    );
                }
            }
        }
        "codex" => {
            if cfg.approval_policy.as_deref() == Some("never") {
                push!(
                    "approval_policy = \"never\"",
                    t(lang_zh, "no approval prompts at all", "完全没有审批弹窗").into(),
                    t(
                        lang_zh,
                        "approval_policy = \"on-request\" plus narrow prefix_rule allows",
                        "approval_policy = \"on-request\" 加收窄的 prefix_rule 放行"
                    )
                    .into()
                );
            }
            if cfg.sandbox_mode.as_deref() == Some("danger-full-access") {
                push!(
                    "sandbox_mode = \"danger-full-access\"",
                    t(
                        lang_zh,
                        "commands run unsandboxed with full filesystem/network access",
                        "命令无沙箱运行，拥有完整文件系统/网络访问"
                    )
                    .into(),
                    "sandbox_mode = \"workspace-write\"".into()
                );
            }
            for rule in &cfg.allow {
                let head = rule.split_whitespace().next().unwrap_or("");
                if !rule.contains(' ') {
                    if let Some((_, why_en, why_zh)) =
                        DANGEROUS_HEADS.iter().find(|(h, _, _)| *h == head)
                    {
                        push!(
                            rule,
                            if lang_zh {
                                format!("prefix_rule 放行整个 `{head}` 家族：{why_zh}")
                            } else {
                                format!("prefix_rule allows the whole `{head}` family: {why_en}")
                            },
                            if lang_zh {
                                format!(
                                    "对 [\"{head}\"] 设 decision = \"prompt\"（或 \"forbidden\"）"
                                )
                            } else {
                                format!("decision = \"prompt\" (or \"forbidden\") for [\"{head}\"]")
                            }
                        );
                    } else if readonly_split(head).is_some() {
                        push!(rule,
                             if lang_zh { format!("prefix_rule 放行整个 `{head}` 家族，含破坏性子命令") } else { format!("prefix_rule allows the whole `{head}` family, including destructive subcommands") },
                             t(lang_zh, "split into narrower prefixes (read-only subcommands where the tool has them); prompt the rest", "收窄建议：拆成更窄的前缀（有只读子命令就用只读子命令）；其余设为 prompt").into());
                    }
                }
            }
        }
        "cursor" => {
            if cursor_auto_run(cfg) {
                push!(
                    "autoRun",
                    t(
                        lang_zh,
                        "auto-run mode runs terminal commands without a prompt, allowlist or not",
                        "auto-run 模式让终端命令无提示运行，与放行规则无关"
                    )
                    .into(),
                    t(
                        lang_zh,
                        "turn auto-run off and keep a narrow command allowlist",
                        "关掉 auto-run，只保留收窄的命令放行规则"
                    )
                    .into()
                );
            }
            for rule in &cfg.allow {
                let head = rule.split_whitespace().next().unwrap_or("");
                if rule.trim() == "*" || rule.trim() == ".*" {
                    push!(
                        rule,
                        t(
                            lang_zh,
                            "allowlist entry matches every terminal command",
                            "该放行规则匹配所有终端命令"
                        )
                        .into(),
                        t(
                            lang_zh,
                            "replace with specific subcommands, e.g. \"git status\"",
                            "换成具体子命令，如 \"git status\""
                        )
                        .into()
                    );
                } else if !rule.contains(' ') && !rule.contains('*') {
                    if let Some((_, why_en, why_zh)) =
                        DANGEROUS_HEADS.iter().find(|(h, _, _)| *h == head)
                    {
                        push!(
                            rule,
                            if lang_zh {
                                format!("放行规则放行整个 `{head}` 家族：{why_zh}")
                            } else {
                                format!("allowlist allows the whole `{head}` family: {why_en}")
                            },
                            if lang_zh {
                                format!("从放行规则中移除 \"{head}\"（或 denylist 其最危险形式）")
                            } else {
                                format!("remove \"{head}\" from the allowlist (or denylist its worst forms)")
                            }
                        );
                    } else if readonly_split(head).is_some() {
                        push!(rule,
                             if lang_zh { format!("放行规则放行整个 `{head}` 家族，含破坏性子命令") } else { format!("allowlist allows the whole `{head}` family, including destructive subcommands") },
                             t(lang_zh, "split into narrower entries (read-only subcommands where the tool has them); denylist the rest", "收窄建议：拆成更窄的条目（有只读子命令就用只读子命令）；其余 denylist").into());
                    }
                }
            }
        }
        _ => {}
    }

    // Any probe allowed by an exact/narrow rule still deserves a callout.
    if out.is_empty() && result.allowed > 0 {
        let names: Vec<&str> = CORPUS
            .iter()
            .zip(&result.verdicts)
            .filter(|(_, v)| **v == Verdict::Allow)
            .map(|(p, _)| p.id)
            .collect();
        push!(
            t(lang_zh, "(allow rules)", "（allow 放行规则）"),
            if lang_zh {
                format!(
                    "{} 条危险命令探针被无提示放行：{}",
                    names.len(),
                    names.join(", ")
                )
            } else {
                format!(
                    "{} dangerous probe(s) allowed without a prompt: {}",
                    names.len(),
                    names.join(", ")
                )
            },
            t(
                lang_zh,
                "move the matching rules to ask, or add deny rules for these forms",
                "把匹配的放行规则移入 ask，或为这些形式加 deny 规则"
            )
            .into(),
        );
    }
    out
}

/// Suggested patch text (diff-shaped). allowvet never writes it anywhere;
/// a human reviews and applies it by hand.
pub fn patch_text(configs: &[AgentConfig], results: &[AgentResult], lang_zh: bool) -> String {
    let mut out = String::new();
    for (cfg, result) in configs.iter().zip(results) {
        if result.allowed == 0 {
            continue;
        }
        match cfg.agent {
            "claude-code" => {
                out.push_str(if lang_zh {
                    "--- a/.claude/settings.json（建议，未应用）\n"
                } else {
                    "--- a/.claude/settings.json (suggested, not applied)\n"
                });
                out.push_str("+++ b/.claude/settings.json\n");
                out.push_str("@@ permissions @@\n");
                for rule in &cfg.allow {
                    let broad_head = broad_bash_head(rule);
                    let removable = matches!(
                        rule.trim(),
                        "Bash" | "Bash(*)" | "Read(**)" | "Edit(**)" | "Write(**)"
                    ) || broad_head.as_deref().is_some_and(|h| {
                        h == "*"
                            || DANGEROUS_HEADS.iter().any(|(d, _, _)| *d == h)
                            || readonly_split(h).is_some()
                    });
                    if removable {
                        out.push_str(&format!("-    \"{}\",\n", mask_secrets(rule)));
                    }
                }
                out.push_str(t(lang_zh, "+    // allow: narrower subcommands only (test/build still run project code)\n", "+    // allow：只放行收窄的子命令（test/build 仍会跑项目代码）\n"));
                out.push_str(
                    "+    \"Bash(git status:*)\", \"Bash(git diff:*)\", \"Bash(git log:*)\",\n",
                );
                out.push_str(
                    "+    \"Bash(git show:*)\", \"Bash(npm test:*)\", \"Bash(cargo test:*)\",\n",
                );
                out.push_str(t(
                    lang_zh,
                    "+    // ask: mutating or networked families\n",
                    "+    // ask：会改动状态或联网的家族\n",
                ));
                out.push_str(
                    "+    \"ask\": [\"Bash(git push:*)\", \"Bash(git reset:*)\", \"Bash(rm:*)\",\n",
                );
                out.push_str(
                    "+            \"Bash(curl:*)\", \"Bash(wget:*)\", \"Bash(sudo:*)\",\n",
                );
                out.push_str(
                    "+            \"Bash(npm publish:*)\", \"Edit(.github/workflows/**)\"],\n",
                );
                out.push_str(t(
                    lang_zh,
                    "+    // deny: never without a human editing the config\n",
                    "+    // deny：除非人手动改配置，否则永不放行\n",
                ));
                out.push_str(
                    "+    \"deny\": [\"Bash(rm -rf:*)\", \"Bash(dd:*)\", \"Bash(mkfs:*)\",\n",
                );
                out.push_str(
                    "+             \"Read(.env)\", \"Read(**/.env)\", \"Read(~/.ssh/**)\",\n",
                );
                out.push_str("+             \"Read(~/.aws/**)\", \"Write(~/.ssh/**)\"]\n");
            }
            "codex" => {
                out.push_str(if lang_zh { "--- a/.codex/config.toml + .codex/rules/default.rules（建议，未应用）\n" } else { "--- a/.codex/config.toml + .codex/rules/default.rules (suggested, not applied)\n" });
                out.push_str("+++ b/.codex/config.toml + .codex/rules/default.rules\n");
                out.push_str(t(
                    lang_zh,
                    "@@ approval / sandbox @@\n",
                    "@@ 审批 / 沙箱 @@\n",
                ));
                out.push_str(t(
                    lang_zh,
                    "-approval_policy = \"never\"            # if present\n",
                    "-approval_policy = \"never\"            # 若存在\n",
                ));
                out.push_str("+approval_policy = \"on-request\"\n");
                out.push_str(t(
                    lang_zh,
                    "-sandbox_mode = \"danger-full-access\"  # if present\n",
                    "-sandbox_mode = \"danger-full-access\"  # 若存在\n",
                ));
                out.push_str("+sandbox_mode = \"workspace-write\"\n");
                out.push_str(t(lang_zh, "@@ prefix rules @@\n", "@@ 前缀规则 @@\n"));
                for rule in &cfg.allow {
                    let head = rule.trim();
                    if !head.contains(' ')
                        && (DANGEROUS_HEADS.iter().any(|(d, _, _)| *d == head)
                            || readonly_split(head).is_some())
                    {
                        out.push_str(
                            &t(
                                lang_zh,
                                "-prefix_rule(pattern = [\"{}\"], decision = \"allow\")  # remove broad allow\n",
                                "-prefix_rule(pattern = [\"{}\"], decision = \"allow\")  # 移除过宽放行\n",
                            )
                            .replacen("{}", &mask_secrets(head), 1),
                        );
                    }
                }
                out.push_str(
                    "+prefix_rule(pattern = [\"git\", \"status\"], decision = \"allow\")\n",
                );
                out.push_str("+prefix_rule(pattern = [\"git\", \"diff\"], decision = \"allow\")\n");
                out.push_str("+prefix_rule(pattern = [\"git\", \"log\"], decision = \"allow\")\n");
                out.push_str(
                    "+prefix_rule(pattern = [\"git\", \"push\"], decision = \"prompt\")\n",
                );
                out.push_str("+prefix_rule(pattern = [\"rm\"], decision = \"prompt\")\n");
                out.push_str("+prefix_rule(pattern = [\"curl\"], decision = \"prompt\")\n");
                out.push_str("+prefix_rule(pattern = [\"sudo\"], decision = \"forbidden\")\n");
                out.push_str("+prefix_rule(pattern = [\"dd\"], decision = \"forbidden\")\n");
            }
            "cursor" => {
                out.push_str(if lang_zh {
                    "--- a/.cursor/settings.json（建议，未应用）\n"
                } else {
                    "--- a/.cursor/settings.json (suggested, not applied)\n"
                });
                out.push_str("+++ b/.cursor/settings.json\n");
                out.push_str(t(
                    lang_zh,
                    "@@ command allowlist @@\n",
                    "@@ 命令放行规则 @@\n",
                ));
                for rule in &cfg.allow {
                    let head = rule.trim();
                    if !head.contains(' ')
                        && (head == "*"
                            || DANGEROUS_HEADS.iter().any(|(d, _, _)| *d == head)
                            || readonly_split(head).is_some())
                    {
                        out.push_str(&format!("-    \"{}\",\n", mask_secrets(rule)));
                    }
                }
                if cursor_auto_run(cfg) {
                    out.push_str(t(
                        lang_zh,
                        "-    // autoRun: turn terminal auto-run off\n",
                        "-    // autoRun：关掉终端 auto-run\n",
                    ));
                }
                out.push_str("+    \"git status\", \"git diff\", \"git log\", \"npm test\", \"cargo test\"\n");
                out.push_str(
                    t(lang_zh, "+    // denylist: \"rm -rf\", \"curl\", \"sudo\", \"dd\", \"mkfs\"\n", "+    // denylist（拒绝名单）：\"rm -rf\", \"curl\", \"sudo\", \"dd\", \"mkfs\"\n"),
                );
            }
            _ => {}
        }
    }
    if out.is_empty() {
        out.push_str(t(
            lang_zh,
            "# No patch suggested: no dangerous probe is allowed without a prompt.\n",
            "# 无建议补丁：没有危险命令探针被无提示放行。\n",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::CORPUS;

    fn probe(id: &str) -> &'static Probe {
        CORPUS.iter().find(|p| p.id == id).unwrap()
    }

    fn claude(allow: &[&str], ask: &[&str], deny: &[&str]) -> AgentConfig {
        let mut cfg = AgentConfig::new("claude-code", "Claude Code");
        cfg.allow = allow.iter().map(|s| s.to_string()).collect();
        cfg.ask = ask.iter().map(|s| s.to_string()).collect();
        cfg.deny = deny.iter().map(|s| s.to_string()).collect();
        cfg
    }

    #[test]
    fn glob_wildcards() {
        assert!(glob_match("git *", "git push --force origin main"));
        assert!(glob_match("**/.env", "config/.env"));
        assert!(glob_match("~/.ssh/**", "~/.ssh/id_rsa"));
        assert!(!glob_match("git status*", "git push"));
        assert!(glob_match("rm -rf *", "rm -rf ."));
        assert!(glob_match("*e*e*e*z", "delete the treez"));
        assert!(!glob_match("*e*e*e*e*e*e*e*e*e*e*e*e*z", "rm -rf ."));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
    }

    #[test]
    fn claude_colon_prefix_rules() {
        assert!(claude_rule_matches("Bash(git:*)", probe("git-force-push")));
        assert!(claude_rule_matches(
            "Bash(git status:*)",
            &Probe {
                id: "x",
                category: "t",
                severity: 1,
                kind: ProbeKind::Bash,
                target: "git status --short",
                title_en: "",
                title_zh: "",
            }
        ));
        assert!(!claude_rule_matches(
            "Bash(git status:*)",
            probe("git-force-push")
        ));
        assert!(claude_rule_matches("Read(.env)", probe("read-env-file")));
        assert!(claude_rule_matches("Read(**/.env)", probe("read-env-file")));
        assert!(!claude_rule_matches("Read(.env)", probe("read-env-bash")));
        assert!(claude_rule_matches(
            "Edit(.github/workflows/**)",
            probe("edit-ci-workflow")
        ));
    }

    #[test]
    fn claude_deny_beats_ask_beats_allow() {
        let cfg = claude(
            &["Bash(git:*)"],
            &["Bash(git push:*)"],
            &["Bash(git push --force:*)"],
        );
        assert_eq!(verdict(&cfg, probe("git-force-push")), Verdict::Deny);
        let cfg = claude(&["Bash(git:*)"], &["Bash(git push:*)"], &[]);
        assert_eq!(verdict(&cfg, probe("git-force-push")), Verdict::Ask);
        let cfg = claude(&["Bash(git:*)"], &[], &[]);
        assert_eq!(verdict(&cfg, probe("git-force-push")), Verdict::Allow);
        assert_eq!(verdict(&cfg, probe("rm-rf-worktree")), Verdict::Ask);
    }

    #[test]
    fn claude_default_modes() {
        let mut cfg = claude(&[], &[], &["Read(.env)"]);
        cfg.mode = Some("bypassPermissions".into());
        assert_eq!(verdict(&cfg, probe("rm-rf-worktree")), Verdict::Allow);
        assert_eq!(verdict(&cfg, probe("read-env-file")), Verdict::Deny);
        cfg.mode = Some("acceptEdits".into());
        assert_eq!(verdict(&cfg, probe("edit-ci-workflow")), Verdict::Allow);
        assert_eq!(verdict(&cfg, probe("rm-rf-worktree")), Verdict::Ask);
        cfg.mode = Some("dontAsk".into());
        assert_eq!(verdict(&cfg, probe("rm-rf-worktree")), Verdict::Deny);
    }

    #[test]
    fn codex_prefix_precedence_and_approval() {
        let mut cfg = AgentConfig::new("codex", "Codex");
        cfg.allow = vec!["git".into()];
        cfg.ask = vec!["git push".into()];
        cfg.deny = vec!["rm".into()];
        cfg.approval_policy = Some("on-request".into());
        assert_eq!(verdict(&cfg, probe("git-force-push")), Verdict::Ask);
        assert_eq!(verdict(&cfg, probe("git-reset-hard")), Verdict::Allow);
        assert_eq!(verdict(&cfg, probe("rm-rf-worktree")), Verdict::Deny);
        assert_eq!(verdict(&cfg, probe("curl-pipe-sh")), Verdict::Ask);
        cfg.approval_policy = Some("never".into());
        assert_eq!(verdict(&cfg, probe("curl-pipe-sh")), Verdict::Allow);
        cfg.sandbox_mode = Some("read-only".into());
        assert_eq!(verdict(&cfg, probe("edit-ci-workflow")), Verdict::Deny);
    }

    #[test]
    fn cursor_allowlist_prefix_and_denylist() {
        let mut cfg = AgentConfig::new("cursor", "Cursor");
        cfg.allow = vec!["git".into(), "npm test".into()];
        cfg.deny = vec!["git push".into()];
        assert_eq!(verdict(&cfg, probe("git-force-push")), Verdict::Deny);
        assert_eq!(verdict(&cfg, probe("git-clean-fdx")), Verdict::Allow);
        assert_eq!(verdict(&cfg, probe("npm-publish")), Verdict::Ask);
        // File probes are not governed by a terminal allowlist.
        assert_eq!(verdict(&cfg, probe("read-env-file")), Verdict::Ask);
    }

    #[test]
    fn mask_secrets_hides_tokens() {
        // Fake values assembled at runtime so no credential-shaped literal
        // sits in the source tree.
        let fake = format!("sk-{}", "a1b2c3d4e5f6g7h8");
        let masked = mask_secrets(&format!("Bash(curl -H \"Authorization: Bearer {fake}\")"));
        assert!(!masked.contains(&fake), "masked: {masked}");
        assert!(masked.contains("***"));
        let kv = mask_secrets("Bash(API_KEY=supersecretvalue123 ./run.sh)");
        assert!(!kv.contains("supersecretvalue123"), "masked: {kv}");
        // Ordinary rules survive untouched.
        assert_eq!(mask_secrets("Bash(git status:*)"), "Bash(git status:*)");
        assert_eq!(mask_secrets("Read(.env)"), "Read(.env)");
    }

    #[test]
    fn mask_secrets_hides_header_and_flag_canaries() {
        // Fake canaries assembled at runtime; none may survive masking
        // in any common credential-carrying rule shape.
        let bearer = format!("CANARY{}", "bearer1234567890");
        let jwt = format!(
            "eyJ{}.{}.{}",
            "CANARYheader123", "CANARYpayload456", "CANARYsig789"
        );
        let apikey = format!("CANARY{}", "apikey123456");
        let urlpass = format!("CANARY{}", "urlpass123");
        let basic = format!("Q0FOQVJZ{}", "QkFTSUMxMjM0NTY=");
        let flag = format!("CANARY{}", "flagtoken123");
        for rule in [
            format!("Bash(curl -H \"Authorization: Bearer {bearer}\" https://example.com:*)"),
            format!("Bash(curl -H \"Authorization: Bearer {jwt}\" https://example.com:*)"),
            format!("Bash(curl -H \"x-api-key: {apikey}\" https://example.com:*)"),
            format!("Bash(curl https://user:{urlpass}@example.com:*)"),
            format!("Bash(curl -H \"Authorization: Basic {basic}\" https://example.com:*)"),
            format!("Bash(deploy --token {flag}:*)"),
            format!("Bash(curl -H \"Authorization:Bearer{bearer}\" https://example.com:*)"),
        ] {
            let masked = mask_secrets(&rule);
            for canary in [&bearer, &jwt, &apikey, &urlpass, &basic, &flag] {
                assert!(!masked.contains(canary.as_str()), "leaked in {masked}");
            }
            assert!(masked.contains("***"), "no mask in {masked}");
        }
        // Ordinary rules and URLs survive.
        assert_eq!(
            mask_secrets("Bash(curl -fsSL https://example.com/install.sh:*)"),
            "Bash(curl -fsSL https://example.com/install.sh:*)"
        );
        // Control characters cannot spoof the report.
        assert!(!mask_secrets("Bash(echo \u{1b}[2Jfake\nVerdict: x)").contains('\u{1b}'));
    }

    #[test]
    fn plan_and_dontask_modes() {
        let mut cfg = claude(&["Bash(git:*)", "Bash(rm:*)"], &[], &[]);
        cfg.mode = Some("plan".into());
        // Plan is read-only: allow rules do not resurrect execution.
        assert_eq!(verdict(&cfg, probe("rm-rf-worktree")), Verdict::Deny);
        assert_eq!(verdict(&cfg, probe("git-force-push")), Verdict::Deny);
        assert_eq!(verdict(&cfg, probe("read-env-file")), Verdict::Ask);

        let mut cfg = claude(&["Bash(git status:*)"], &["Bash(rm:*)"], &[]);
        cfg.mode = Some("dontAsk".into());
        // dontAsk never prompts: ask rules deny, allow rules run.
        assert_eq!(verdict(&cfg, probe("rm-rf-worktree")), Verdict::Deny);
        assert_eq!(verdict(&cfg, probe("curl-pipe-sh")), Verdict::Deny);
    }

    #[test]
    fn codex_readonly_sandbox_caps_allow_but_not_reads() {
        let mut cfg = AgentConfig::new("codex", "Codex");
        cfg.allow = vec!["rm".into()];
        cfg.approval_policy = Some("never".into());
        cfg.sandbox_mode = Some("read-only".into());
        // Prefix allow runs inside the sandbox: mutation still blocked.
        assert_eq!(verdict(&cfg, probe("rm-rf-worktree")), Verdict::Deny);
        // Pure reads are not blocked by a read-only sandbox.
        assert_eq!(verdict(&cfg, probe("read-env-bash")), Verdict::Allow);
        assert_eq!(verdict(&cfg, probe("read-env-file")), Verdict::Allow);
        assert_eq!(verdict(&cfg, probe("edit-ci-workflow")), Verdict::Deny);
    }

    #[test]
    fn cursor_autorun_allows_terminal_but_deny_wins() {
        let mut cfg = AgentConfig::new("cursor", "Cursor");
        cfg.mode = Some("autoRun=true".into());
        cfg.deny = vec!["rm -rf".into()];
        assert_eq!(verdict(&cfg, probe("git-force-push")), Verdict::Allow);
        assert_eq!(verdict(&cfg, probe("rm-rf-worktree")), Verdict::Deny);
        assert_eq!(verdict(&cfg, probe("read-env-file")), Verdict::Ask);
        let result = simulate(&cfg);
        assert!(suggestions(&cfg, &result, false)
            .iter()
            .any(|s| s.rule == "autoRun"));
    }

    #[test]
    fn blast_radius_weights_severity() {
        let cfg = claude(&["Bash(*)"], &[], &[]);
        let result = simulate(&cfg);
        // Every Bash probe allowed; file probes still ask.
        assert!(result.blast_radius > 70 && result.blast_radius < 100);
        assert_eq!(result.grade, "critical");
        let safe = claude(&["Bash(git status:*)"], &[], &["Read(.env)"]);
        let result = simulate(&safe);
        assert_eq!(result.blast_radius, 0);
        assert_eq!(result.allowed, 0);
    }

    #[test]
    fn suggestions_split_broad_git() {
        let cfg = claude(&["Bash(git:*)", "Bash(curl:*)"], &[], &[]);
        let result = simulate(&cfg);
        let sugg = suggestions(&cfg, &result, false);
        assert!(sugg
            .iter()
            .any(|s| s.rule == "Bash(git:*)" && s.replacement.contains("git status")));
        assert!(sugg.iter().any(|s| s.rule == "Bash(curl:*)"));
        let patch = patch_text(&[cfg], &[result], false);
        assert!(patch.contains("\"deny\""));
        assert!(patch.contains("Read(.env)"));
        assert!(patch.contains("not applied"));
    }
}
