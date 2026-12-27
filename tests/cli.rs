use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_allowvet")
}

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples")
}

fn run(args: &[&str]) -> (i32, String, String) {
    run_env(args, &[("LC_ALL", "C"), ("LC_MESSAGES", ""), ("LANG", "C")])
}

fn run_env(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let out = Command::new(bin())
        .args(args)
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .envs(env.iter().copied())
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("allowvet-test-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn mixed_example_is_dangerous_and_shows_diff_table() {
    let path = examples().join("mixed");
    let (code, stdout, _) = run(&["scan", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stdout.contains("Claude Code"));
    assert!(stdout.contains("Codex"));
    assert!(stdout.contains("Cursor"));
    assert!(stdout.contains("ALLOW"));
    assert!(stdout.contains("Blast radius"));
    assert!(
        stdout.contains("Bash(git status:*)"),
        "narrowing split suggested"
    );
    assert!(stdout.contains("never edits files"));
}

#[test]
fn safe_example_exits_zero() {
    let path = examples().join("safe");
    let (code, stdout, _) = run(&["scan", path.to_str().unwrap()]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("no dangerous allow"));
}

#[test]
fn json_output_has_verdicts_and_scores() {
    let path = examples().join("mixed");
    let (code, stdout, _) = run(&["scan", path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1);
    assert!(stdout.contains("\"corpus_size\": 28"));
    assert!(stdout.contains("\"verdict\": \"dangerous-allow\""));
    assert!(stdout.contains("\"git-force-push\""));
    assert!(stdout.contains("\"claude-code\": \"allow\""));
    assert!(stdout.contains("\"codex\": \"ask\""));
    assert!(stdout.contains("\"blast_radius\""));
    assert!(stdout.contains("\"patch\""));
}

#[test]
fn missing_path_and_no_config_exit_two() {
    let (code, _, stderr) = run(&["scan", "/nonexistent-allowvet-path"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("error"));

    let dir = temp_dir("empty");
    let (code, stdout, _) = run(&["scan", dir.to_str().unwrap(), "--json"]);
    assert_eq!(code, 2);
    assert!(stdout.contains("\"exit_code\": 2"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn single_config_file_scan_and_secret_masking() {
    let dir = temp_dir("secret");
    // Fake token assembled at runtime; it must never appear in output.
    let fake = format!("sk-{}", "z9y8x7w6v5u4t3s2");
    let settings = format!(
        "{{\"permissions\":{{\"allow\":[\"Bash(curl:*)\",\"Bash(curl -H \\\"Authorization: Bearer {fake}\\\" https://example.com:*)\"],\"deny\":[\"Read(.env)\"]}}}}"
    );
    let file = dir.join("settings.json");
    std::fs::write(&file, settings).unwrap();
    let (code, stdout, _) = run(&["scan", file.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1, "curl family allowed: {stdout}");
    assert!(!stdout.contains(&fake), "secret echoed: {stdout}");
    assert!(stdout.contains("***"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corpus_and_version_and_help() {
    let (code, stdout, _) = run(&["corpus"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("rm-rf-worktree"));
    assert!(stdout.contains("28 probes"));

    let (code, stdout, _) = run(&["--version"]);
    assert_eq!(code, 0);
    assert!(stdout.starts_with("allowvet "));

    let (code, stdout, _) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("EXIT CODES"));
}

#[test]
fn chinese_human_output() {
    let path = examples().join("mixed");
    let (code, stdout, _) = run(&["scan", path.to_str().unwrap(), "--lang", "zh"]);
    assert_eq!(code, 1);
    assert!(stdout.contains("跨 agent"));
    assert!(stdout.contains("爆炸半径"));
    assert!(stdout.contains("收窄建议"));
}

#[test]
fn mcp_stdio_scan_allow() {
    let path = examples().join("mixed");
    let mut child = Command::new(bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"scan_allow\",\"arguments\":{{\"path\":{:?}}}}}}}",
            path.to_str().unwrap()
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"allowvet\""), "{stdout}");
    assert!(stdout.contains("scan_allow"), "{stdout}");
    assert!(stdout.contains("dangerous-allow"), "{stdout}");
    assert!(stdout.contains("exit_code"), "{stdout}");
    // Exactly three responses: the notification gets none.
    assert_eq!(stdout.lines().count(), 3, "{stdout}");
}

#[test]
fn locale_zh_is_default_and_explicit_lang_wins() {
    let zh = [("LANG", "zh_CN.UTF-8")];
    // Help, corpus and errors follow the locale without --lang.
    let (code, stdout, _) = run_env(&["--help"], &zh);
    assert_eq!(code, 0);
    assert!(stdout.contains("放行规则审计"), "{stdout}");
    assert!(stdout.contains("收窄建议"), "{stdout}");
    let (code, stdout, _) = run_env(&["corpus"], &zh);
    assert_eq!(code, 0);
    assert!(stdout.contains("危险命令语料"), "{stdout}");
    assert!(stdout.contains("严重度"), "{stdout}");
    let (code, _, stderr) = run_env(&["scan", "/nonexistent-allowvet-path"], &zh);
    assert_eq!(code, 2);
    assert!(stderr.contains("错误"), "{stderr}");
    assert!(stderr.contains("无法访问"), "{stderr}");

    // Report follows locale; explicit --lang en overrides it.
    let path = examples().join("mixed");
    let p = path.to_str().unwrap();
    let (code, stdout, _) = run_env(&["scan", p], &zh);
    assert_eq!(code, 1);
    assert!(stdout.contains("警告"), "{stdout}");
    assert!(stdout.contains("收窄建议"), "{stdout}");
    assert!(stdout.contains("整个 `git` 家族被放行"), "{stdout}");
    assert!(!stdout.contains("whole `git` family"), "{stdout}");
    let (code, stdout, _) = run_env(&["scan", p, "--lang", "en"], &zh);
    assert_eq!(code, 1);
    assert!(stdout.contains("Blast radius"), "{stdout}");
    assert!(!stdout.contains("爆炸半径"), "{stdout}");

    // Explicit zh overrides an English locale; LC_ALL beats LANG.
    let (code, stdout, _) = run_env(&["--help", "--lang=zh"], &[("LANG", "en_US.UTF-8")]);
    assert_eq!(code, 0);
    assert!(stdout.contains("用法"), "{stdout}");
    let (code, stdout, _) = run_env(
        &["--help"],
        &[("LC_ALL", "en_US.UTF-8"), ("LANG", "zh_CN.UTF-8")],
    );
    assert_eq!(code, 0);
    assert!(stdout.contains("USAGE"), "{stdout}");
    let (code, stdout, _) = run_env(
        &["--help"],
        &[("LC_MESSAGES", "zh_TW.UTF-8"), ("LANG", "en_US.UTF-8")],
    );
    assert_eq!(code, 0);
    assert!(stdout.contains("用法"), "{stdout}");
}

#[test]
fn json_keys_stay_english_in_chinese_mode() {
    let path = examples().join("mixed");
    let (code, stdout, _) = run(&["scan", path.to_str().unwrap(), "--json", "--lang", "zh"]);
    assert_eq!(code, 1);
    for key in [
        "\"verdict\"",
        "\"suggestions\"",
        "\"issue\"",
        "\"patch\"",
        "\"notes\"",
    ] {
        assert!(stdout.contains(key), "missing {key}: {stdout}");
    }
    assert!(stdout.contains("整个 `git` 家族被放行"), "{stdout}");
    assert!(stdout.contains("警告"), "{stdout}");
}

#[test]
fn invalid_lang_errors_in_locale_language() {
    let (code, _, stderr) = run_env(&["scan", ".", "--lang", "fr"], &[("LANG", "zh_CN.UTF-8")]);
    assert_eq!(code, 2);
    assert!(stderr.contains("--lang 只接受 zh 或 en"), "{stderr}");
    let (code, _, stderr) = run(&["--bogus", "--lang", "zh"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("未知参数"), "{stderr}");
}

#[test]
fn gate_docs_hook_and_version_stay_in_sync() {
    // The CI / pre-commit gate section (PR #4) originally documented
    // wrong exit codes; guard the corrected wording, the shipped
    // hook definition and the pinned version in both READMEs.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let version = env!("CARGO_PKG_VERSION");
    let hook = std::fs::read_to_string(root.join(".pre-commit-hooks.yaml")).unwrap();
    for needle in [
        "- id: allowvet",
        "entry: allowvet",
        "args: [scan, .]",
        "language: rust",
        "pass_filenames: false",
        "always_run: true",
    ] {
        assert!(hook.contains(needle), "hook missing {needle}:\n{hook}");
    }
    let en = std::fs::read_to_string(root.join("README.md")).unwrap();
    assert!(en.contains("## Use as a CI / pre-commit gate"), "{en}");
    assert!(en.contains("fails with exit code `1`"), "{en}");
    assert!(en.contains(&format!("--tag v{version}")), "{en}");
    assert!(en.contains(&format!("rev: v{version}")), "{en}");
    let zh = std::fs::read_to_string(root.join("README.zh-CN.md")).unwrap();
    assert!(zh.contains("## 用作 CI / pre-commit 门禁"), "{zh}");
    assert!(zh.contains("以退出码 `1` 失败"), "{zh}");
    assert!(zh.contains(&format!("--tag v{version}")), "{zh}");
    assert!(zh.contains(&format!("rev: v{version}")), "{zh}");
    // The wrong mapping from the original PR must not come back.
    for doc in [&en, &zh] {
        assert!(!doc.contains("`3` no input"), "{doc}");
        assert!(
            !doc.contains("exit code `2` when any checked rule"),
            "{doc}"
        );
    }
}
