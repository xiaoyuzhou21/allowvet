//! allowvet — cross-agent allowlist audit.
//!
//! Simulates a fixed corpus of dangerous actions against the permission
//! rules of Claude Code, Codex and Cursor, diffs the agents, scores the
//! blast radius of unprompted allows, and suggests narrowing patches.
//! Read-only: it never edits a config file and never echoes secrets.

mod corpus;
mod discover;
mod json;
mod mcp;
mod report;
mod rules;

use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "\
allowvet — cross-agent allowlist audit (Claude Code / Codex / Cursor)

USAGE:
    allowvet scan [PATH] [--json] [--lang en|zh]
    allowvet [PATH] [--json] [--lang en|zh]   (shorthand for scan)
    allowvet corpus [--json] [--lang en|zh]
    allowvet mcp                              (MCP server over stdio)
    allowvet --help | --version

SCAN:
    PATH defaults to the current directory. A directory is searched for
    .claude/settings*.json, .codex/config.toml, .codex/rules/*.rules and
    .cursor/*.json (best-effort for Codex/Cursor). A single config file
    can be passed directly.

    A built-in corpus of 24 dangerous probes (rm -rf, curl | sh,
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args) as u8)
}

fn run(args: &[String]) -> i32 {
    if args
        .iter()
        .any(|a| a == "--help" || a == "-h" || a == "help")
    {
        print!("{HELP}");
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
    let mut lang_zh = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--lang" => {
                i += 1;
                match args.get(i).map(String::as_str) {
                    Some("zh") => lang_zh = true,
                    Some("en") => lang_zh = false,
                    _ => return usage_error("--lang expects en or zh"),
                }
            }
            "--lang=zh" => lang_zh = true,
            "--lang=en" => lang_zh = false,
            flag if flag.starts_with('-') => {
                return usage_error(&format!("unknown flag: {flag}"));
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    match positional.first().map(String::as_str) {
        Some("mcp") => {
            if positional.len() > 1 {
                return usage_error("mcp takes no path argument");
            }
            mcp::serve()
        }
        Some("corpus") => {
            if positional.len() > 1 {
                return usage_error("corpus takes no path argument");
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
                return usage_error("scan takes at most one path");
            }
            let path = positional.get(1).cloned().unwrap_or_else(|| ".".into());
            scan(&path, json_out, lang_zh)
        }
        Some(path) => {
            if positional.len() > 1 {
                return usage_error("expected at most one path (try: allowvet scan <path>)");
            }
            scan(path, json_out, lang_zh)
        }
        None => scan(".", json_out, lang_zh),
    }
}

fn scan(path: &str, json_out: bool, lang_zh: bool) -> i32 {
    match discover::discover(Path::new(path)) {
        Ok(configs) => {
            let report = report::Report::build(path.to_string(), configs);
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
                eprintln!("allowvet: error: {message}");
            }
            2
        }
    }
}

fn usage_error(message: &str) -> i32 {
    eprintln!("allowvet: error: {message}\n\n{HELP}");
    2
}
