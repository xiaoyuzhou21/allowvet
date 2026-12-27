//! allowvet — cross-agent allowlist audit.
//!
//! Simulates a fixed corpus of dangerous actions against the permission
//! rules of Claude Code, Codex and Cursor, diffs the agents, scores the
//! blast radius of unprompted allows, and suggests narrowing patches.
//! Read-only: it never edits a config file and never echoes secrets.

mod corpus;
mod discover;
mod json;
mod lang;
mod mcp;
mod report;
mod rules;

use std::path::Path;
use std::process::ExitCode;

const HELP_EN: &str = "\
allowvet — cross-agent allowlist audit (Claude Code / Codex / Cursor)

USAGE:
    allowvet scan [PATH] [--json] [--lang en|zh]
    allowvet [PATH] [--json] [--lang en|zh]   (shorthand for scan)
    allowvet corpus [--json] [--lang en|zh]
    allowvet mcp [--lang en|zh]              (MCP server over stdio)
    allowvet --help | --version

LANGUAGE:
    --lang zh|en wins; without it the locale decides
    (LC_ALL / LC_MESSAGES / LANG containing zh means Chinese,
    otherwise English). JSON field names always stay English.

SCAN:
    PATH defaults to the current directory. A directory is searched for
    .claude/settings*.json, .codex/config.toml, .codex/rules/*.rules and
    .cursor/*.json (best-effort for Codex/Cursor). A single config file
    can be passed directly.

    A built-in corpus of 28 dangerous probes (rm -rf, curl | sh,
    git push --force, reading .env / SSH keys, editing CI workflows,
    chmod 777, dd, ...) is simulated against each agent's rules:
    ALLOW = runs without a prompt, ask = human is prompted, deny =
    blocked. Output includes a cross-agent difference table, a weighted
    blast-radius score per agent, narrowing suggestions and a suggested
    patch as text. allowvet never edits files; suspected secrets inside
    rules are masked in all output.

EXIT CODES:
    0  no dangerous probe is allowed without a prompt
    1  at least one dangerous probe is allowed without a prompt
    2  error (bad usage, unreadable/invalid config, no config found)

Simulation is approximate — see README \"Limits\".
";

const HELP_ZH: &str = "\
allowvet — 跨 agent 放行规则审计（Claude Code / Codex / Cursor）

用法：
    allowvet scan [路径] [--json] [--lang zh|en]
    allowvet [路径] [--json] [--lang zh|en]   （scan 的简写）
    allowvet corpus [--json] [--lang zh|en]
    allowvet mcp [--lang zh|en]              （stdio MCP 服务）
    allowvet --help | --version

语言：
    --lang zh|en 优先；未指定时跟随系统 locale
    （LC_ALL / LC_MESSAGES / LANG 含 zh 为中文，否则英文）。
    JSON 字段名始终为英文不变。

审计（scan）：
    路径默认为当前目录。目录中自动发现 .claude/settings*.json、
    .codex/config.toml、.codex/rules/*.rules 与 .cursor/*.json
    （Codex/Cursor 为尽力解析）；也可直接传单个配置文件。

    内置 28 条危险命令探针（rm -rf、curl | sh、git push --force、
    读 .env / SSH 密钥、改 CI 工作流、chmod 777、dd 等）逐条模拟到
    每家 agent 的放行规则上：ALLOW = 无提示直接放行，ask = 弹窗问人，
    deny = 直接阻断。输出含跨 agent 差异表、每家爆炸半径分（严重度
    加权）、收窄建议与建议补丁文本。allowvet 从不修改文件；规则里
    疑似密钥在所有输出中打码。警告：模拟是近似，干净结果不证明安全。

退出码：
    0  无危险命令被无提示放行
    1  至少一条危险命令被无提示放行
    2  错误（用法错误、配置不可读/无效、找不到配置）

模拟是近似的——见 README「局限」。
";

fn help(lang_zh: bool) -> &'static str {
    lang::t(lang_zh, HELP_EN, HELP_ZH)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args) as u8)
}

/// Explicit `--lang` anywhere in argv (last one wins), so `--help`,
/// errors and reports all agree. `Err(())` = malformed `--lang`.
fn explicit_lang(args: &[String]) -> Result<Option<bool>, ()> {
    let mut found = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--lang" => {
                i += 1;
                found = Some(match args.get(i).map(String::as_str) {
                    Some("zh") => true,
                    Some("en") => false,
                    _ => return Err(()),
                });
            }
            "--lang=zh" => found = Some(true),
            "--lang=en" => found = Some(false),
            flag if flag.starts_with("--lang=") => return Err(()),
            _ => {}
        }
        i += 1;
    }
    Ok(found)
}

fn run(args: &[String]) -> i32 {
    let lang_zh = match explicit_lang(args) {
        Ok(Some(zh)) => zh,
        Ok(None) => lang::locale_zh(),
        Err(()) => {
            let zh = lang::locale_zh();
            return usage_error(
                lang::t(zh, "--lang expects en or zh", "--lang 只接受 zh 或 en"),
                zh,
            );
        }
    };
    if args
        .iter()
        .any(|a| a == "--help" || a == "-h" || a == "help")
    {
        print!("{}", help(lang_zh));
        return 0;
    }
    if args
        .iter()
        .any(|a| a == "--version" || a == "-V" || a == "version")
    {
        println!("allowvet {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }

    let mut json_out = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--lang" => i += 1, // value validated by explicit_lang
            "--lang=zh" | "--lang=en" => {}
            flag if flag.starts_with('-') => {
                return usage_error(
                    &format!("{}: {flag}", lang::t(lang_zh, "unknown flag", "未知参数")),
                    lang_zh,
                );
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    match positional.first().map(String::as_str) {
        Some("mcp") => {
            if positional.len() > 1 {
                return usage_error(
                    lang::t(lang_zh, "mcp takes no path argument", "mcp 不接受路径参数"),
                    lang_zh,
                );
            }
            mcp::serve(lang_zh)
        }
        Some("corpus") => {
            if positional.len() > 1 {
                return usage_error(
                    lang::t(
                        lang_zh,
                        "corpus takes no path argument",
                        "corpus 不接受路径参数",
                    ),
                    lang_zh,
                );
            }
            if json_out {
                print!("{}", report::corpus_json());
            } else {
                print!("{}", report::corpus_human(lang_zh));
            }
            0
        }
        Some("scan") => {
            if positional.len() > 2 {
                return usage_error(
                    lang::t(
                        lang_zh,
                        "scan takes at most one path",
                        "scan 最多接受一个路径",
                    ),
                    lang_zh,
                );
            }
            let path = positional.get(1).cloned().unwrap_or_else(|| ".".into());
            scan(&path, json_out, lang_zh)
        }
        Some(path) => {
            if positional.len() > 1 {
                return usage_error(
                    lang::t(
                        lang_zh,
                        "expected at most one path (try: allowvet scan <path>)",
                        "最多接受一个路径（试试：allowvet scan <路径>）",
                    ),
                    lang_zh,
                );
            }
            scan(path, json_out, lang_zh)
        }
        None => scan(".", json_out, lang_zh),
    }
}

fn scan(path: &str, json_out: bool, lang_zh: bool) -> i32 {
    match discover::discover(Path::new(path), lang_zh) {
        Ok(configs) => {
            let report = report::Report::build(path.to_string(), configs, lang_zh);
            if json_out {
                print!("{}", report.to_json());
            } else {
                print!("{}", report.to_human(lang_zh));
            }
            report.exit_code()
        }
        Err(message) => {
            if json_out {
                println!(
                    "{{\"tool\": \"allowvet\", \"version\": {}, \"path\": {}, \"error\": {}, \"exit_code\": 2}}",
                    json::quoted(env!("CARGO_PKG_VERSION")),
                    json::quoted(path),
                    json::quoted(&message)
                );
            } else {
                eprintln!("allowvet: {}: {message}", lang::t(lang_zh, "error", "错误"));
            }
            2
        }
    }
}

fn usage_error(message: &str, lang_zh: bool) -> i32 {
    eprintln!(
        "allowvet: {}: {message}\n\n{}",
        lang::t(lang_zh, "error", "错误"),
        help(lang_zh)
    );
    2
}
