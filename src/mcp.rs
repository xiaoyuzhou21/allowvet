//! Minimal MCP server over stdio (line-delimited JSON-RPC 2.0).
//!
//! One tool: `scan_allow` — same engine as `allowvet scan --json`.
//! Dangerous allows are a normal result (with the exit code in the
//! payload), not an MCP error; only scan failures set `isError`.

use crate::discover;
use crate::json::{self, Value};
use crate::lang::t;
use crate::report::Report;
use std::io::{BufRead, Write};
use std::path::Path;

pub fn serve(lang_zh: bool) -> i32 {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(response) = handle_line(line, lang_zh) {
            let _ = writeln!(stdout, "{response}");
            let _ = stdout.flush();
        }
    }
    0
}

fn handle_line(line: &str, lang_zh: bool) -> Option<String> {
    let request = match json::parse(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(error_response(
                "null",
                -32700,
                &format!("{}: {e}", t(lang_zh, "parse error", "解析错误")),
            ))
        }
    };
    let id = request.get("id").cloned();
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    // Notifications have no id and get no response.
    let id_json = json::serialize(id.as_ref()?);
    match method {
        "initialize" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"allowvet\",\"version\":{}}}}}}}",
            json::quoted(env!("CARGO_PKG_VERSION"))
        )),
        "ping" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{}}}}"
        )),
        "tools/list" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{\"tools\":[{{\"name\":\"scan_allow\",\"description\":{},\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"path\":{{\"type\":\"string\",\"description\":{}}}}},\"additionalProperties\":false}}}}]}}}}",
            json::quoted(t(
                lang_zh,
                "Audit Claude Code / Codex / Cursor permission allowlists by simulating a 24-probe dangerous-command corpus against each agent's rules. Returns a cross-agent verdict table, blast-radius scores, narrowing suggestions and a suggested patch (never applied). Read-only; suspected secrets in rules are masked.",
                "审计 Claude Code / Codex / Cursor 的放行规则：把 24 条危险命令语料逐条模拟到每家 agent 的规则上，返回跨 agent 判定表、爆炸半径分、收窄建议与建议补丁（从不自动应用）。只读；规则里疑似密钥会打码。"
            )),
            json::quoted(t(
                lang_zh,
                "Project directory or single config file to scan (default: current directory)",
                "要审计的项目目录或单个配置文件（默认：当前目录）"
            ))
        )),
        "tools/call" => {
            let params = request.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if name != "scan_allow" {
                return Some(error_response(
                    &id_json,
                    -32602,
                    &format!("{}: {name}", t(lang_zh, "unknown tool", "未知工具")),
                ));
            }
            // A present-but-wrong-typed path must not silently fall
            // back to scanning the current directory and reporting on
            // the wrong project.
            let arguments = params.get("arguments");
            if let Some(args) = arguments {
                if !matches!(args, Value::Object(_) | Value::Null) {
                    return Some(error_response(
                        &id_json,
                        -32602,
                        t(lang_zh, "arguments must be an object", "arguments 必须是对象"),
                    ));
                }
            }
            let path = match arguments.and_then(|a| a.get("path")) {
                None | Some(Value::Null) => ".".to_string(),
                Some(Value::Str(s)) => s.clone(),
                Some(_) => {
                    return Some(error_response(
                        &id_json,
                        -32602,
                        t(lang_zh, "path must be a string", "path 必须是字符串"),
                    ));
                }
            };
            Some(call_scan_allow(&id_json, &path, lang_zh))
        }
        _ => Some(error_response(
            &id_json,
            -32601,
            &format!("{}: {method}", t(lang_zh, "method not found", "方法不存在")),
        )),
    }
}

fn call_scan_allow(id_json: &str, path: &str, lang_zh: bool) -> String {
    match discover::discover(Path::new(path), lang_zh) {
        Ok(configs) => {
            let report = Report::build(path.to_string(), configs, lang_zh);
            let payload = report.to_json();
            // Embed the exit code so MCP callers can gate on it exactly
            // like CLI callers gate on the process exit code.
            let payload_with_code = payload.replacen(
                "\"tool\": \"allowvet\",",
                &format!(
                    "\"tool\": \"allowvet\",\n  \"exit_code\": {},",
                    report.exit_code()
                ),
                1,
            );
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"structuredContent\":{},\"isError\":false}}}}",
                json::quoted(&payload_with_code),
                json::compact(&payload_with_code)
            )
        }
        Err(message) => {
            let payload = format!(
                "{{\"tool\":\"allowvet\",\"exit_code\":2,\"error\":{}}}",
                json::quoted(&message)
            );
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"structuredContent\":{},\"isError\":true}}}}",
                json::quoted(&payload),
                payload
            )
        }
    }
}

fn error_response(id_json: &str, code: i32, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        json::quoted(message)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_and_tools_list() {
        let resp = handle_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            false,
        )
        .unwrap();
        assert!(resp.contains("\"allowvet\""));
        let resp = handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, false).unwrap();
        assert!(resp.contains("scan_allow"));
    }

    #[test]
    fn notification_gets_no_response() {
        assert!(handle_line(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            false
        )
        .is_none());
    }

    #[test]
    fn wrong_typed_path_is_invalid_params_not_cwd_scan() {
        let resp = handle_line(
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"scan_allow","arguments":{"path":123}}}"#,
            true,
        )
        .unwrap();
        assert!(resp.contains("-32602"), "{resp}");
        assert!(!resp.contains("structuredContent"), "{resp}");
    }

    #[test]
    fn scan_error_is_iserror_with_exit_code_2() {
        let resp = handle_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan_allow","arguments":{"path":"/nonexistent-allowvet-test"}}}"#,
            false,
        )
        .unwrap();
        assert!(resp.contains("\"isError\":true"));
        assert!(resp.contains("exit_code"));
    }
}
