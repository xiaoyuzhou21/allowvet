//! Report assembly: cross-agent table, JSON, suggestions, patch text.

use crate::corpus::CORPUS;
use crate::json;
use crate::lang::t;
use crate::rules::{
    mask_secrets, patch_text, simulate, suggestions, AgentConfig, AgentResult, Suggestion,
};

pub struct Report {
    pub path: String,
    pub configs: Vec<AgentConfig>,
    pub results: Vec<AgentResult>,
    pub suggestions: Vec<Suggestion>,
    pub patch: String,
    /// Probes where present agents disagree on the verdict.
    pub differences: usize,
    pub dangerous_allows: usize,
    pub worst_agent: Option<&'static str>,
    pub worst_score: u32,
    pub lang_zh: bool,
}

impl Report {
    pub fn build(path: String, configs: Vec<AgentConfig>, lang_zh: bool) -> Report {
        let results: Vec<AgentResult> = configs.iter().map(simulate).collect();
        let mut all_suggestions = Vec::new();
        for (cfg, result) in configs.iter().zip(&results) {
            all_suggestions.extend(suggestions(cfg, result, lang_zh));
        }
        let patch = patch_text(&configs, &results, lang_zh);
        let differences = (0..CORPUS.len())
            .filter(|&i| {
                let first = results[0].verdicts[i];
                results.iter().any(|r| r.verdicts[i] != first)
            })
            .count();
        let dangerous_allows: usize = results.iter().map(|r| r.allowed).sum();
        let (worst_agent, worst_score) = configs
            .iter()
            .zip(&results)
            .max_by_key(|(_, r)| r.blast_radius)
            .map(|(c, r)| (Some(c.agent), r.blast_radius))
            .unwrap_or((None, 0));
        Report {
            path,
            configs,
            results,
            suggestions: all_suggestions,
            patch,
            differences,
            dangerous_allows,
            worst_agent,
            worst_score,
            lang_zh,
        }
    }

    pub fn exit_code(&self) -> i32 {
        if self.dangerous_allows > 0 {
            1
        } else {
            0
        }
    }

    pub fn verdict_word(&self) -> &'static str {
        if self.dangerous_allows > 0 {
            "dangerous-allow"
        } else {
            "no-dangerous-allow"
        }
    }

    fn notes(&self) -> Vec<String> {
        let zh = self.lang_zh;
        let mut notes = vec![
            t(zh, "Simulation is approximate: compound commands, redirects, env vars, hooks, managed settings and MCP tools are not fully modeled.", "警告：模拟是近似的——复合命令、重定向、环境变量、hooks、企业托管设置与 MCP 工具未被完整建模。").to_string(),
            t(zh, "ALLOW means \"no prompt in this simulation\", not \"exploited\"; ask is not \"safe\" (prompt fatigue is real).", "ALLOW 指「本次模拟中无提示放行」，不等于「已被利用」；ask 也不等于「安全」（提示疲劳真实存在）。").to_string(),
            t(zh, "Suggested patch is text only; allowvet never edits config files.", "建议补丁只是文本；allowvet 从不修改配置文件。").to_string(),
            t(zh, "Default-mode behavior is coarse: real agents may run some read-only or workspace-local actions unprompted even with no allow rule (notably Codex sandbox modes), so a clean result is not proof of safety.", "默认模式行为是粗粒度的：真实 agent 即使没有放行规则，也可能无提示运行某些只读/工作区内动作（尤其 Codex 沙箱模式），所以干净结果不证明安全。").to_string(),
        ];
        for cfg in &self.configs {
            for note in &cfg.notes {
                if !notes.contains(note) {
                    notes.push(note.clone());
                }
            }
        }
        notes
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!(
            "  \"tool\": \"allowvet\",\n  \"version\": {},\n  \"path\": {},\n  \"corpus_size\": {},\n",
            json::quoted(env!("CARGO_PKG_VERSION")),
            json::quoted(&self.path),
            CORPUS.len()
        ));
        // agents
        out.push_str("  \"agents\": [");
        for (i, (cfg, result)) in self.configs.iter().zip(&self.results).enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("\n    {\n");
            out.push_str(&format!(
                "      \"agent\": {},\n      \"label\": {},\n      \"files\": {},\n      \"mode\": {},\n",
                json::quoted(cfg.agent),
                json::quoted(cfg.label),
                string_array(&cfg.files),
                cfg.mode
                    .as_ref()
                    .map(|m| json::quoted(&mask_secrets(m)))
                    .unwrap_or_else(|| "null".into())
            ));
            out.push_str(&format!(
                "      \"rules\": {{\"allow\": {}, \"ask\": {}, \"deny\": {}}},\n",
                string_array(&masked(&cfg.allow)),
                string_array(&masked(&cfg.ask)),
                string_array(&masked(&cfg.deny))
            ));
            out.push_str(&format!(
                "      \"allowed_probes\": {},\n      \"blast_radius\": {},\n      \"grade\": {}\n    }}",
                result.allowed,
                result.blast_radius,
                json::quoted(result.grade)
            ));
        }
        out.push_str("\n  ],\n");
        // results table
        out.push_str("  \"results\": [");
        for (i, probe) in CORPUS.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let verdicts: Vec<String> = self
                .configs
                .iter()
                .zip(&self.results)
                .map(|(cfg, r)| {
                    format!(
                        "{}: {}",
                        json::quoted(cfg.agent),
                        json::quoted(r.verdicts[i].as_str())
                    )
                })
                .collect();
            let differs = self
                .results
                .iter()
                .any(|r| r.verdicts[i] != self.results[0].verdicts[i]);
            out.push_str(&format!(
                "\n    {{\"id\": {}, \"category\": {}, \"severity\": {}, \"probe\": {}, \"title_en\": {}, \"title_zh\": {}, \"verdicts\": {{{}}}, \"differs\": {}}}",
                json::quoted(probe.id),
                json::quoted(probe.category),
                probe.severity,
                json::quoted(&probe.display()),
                json::quoted(probe.title_en),
                json::quoted(probe.title_zh),
                verdicts.join(", "),
                differs
            ));
        }
        out.push_str("\n  ],\n");
        out.push_str(&format!(
            "  \"differences\": {},\n  \"dangerous_allows\": {},\n",
            self.differences, self.dangerous_allows
        ));
        out.push_str(&format!(
            "  \"overall\": {{\"worst_agent\": {}, \"blast_radius\": {}, \"verdict\": {}}},\n",
            self.worst_agent
                .map(json::quoted)
                .unwrap_or_else(|| "null".into()),
            self.worst_score,
            json::quoted(self.verdict_word())
        ));
        out.push_str("  \"suggestions\": [");
        for (i, s) in self.suggestions.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "\n    {{\"agent\": {}, \"rule\": {}, \"issue\": {}, \"replacement\": {}}}",
                json::quoted(s.agent),
                json::quoted(&s.rule),
                json::quoted(&s.issue),
                json::quoted(&s.replacement)
            ));
        }
        if !self.suggestions.is_empty() {
            out.push('\n');
        }
        out.push_str("  ],\n");
        out.push_str(&format!(
            "  \"patch\": {},\n  \"notes\": {}\n}}\n",
            json::quoted(&self.patch),
            string_array(&self.notes())
        ));
        out
    }

    pub fn to_human(&self, lang_zh: bool) -> String {
        let mut out = String::new();
        if lang_zh {
            out.push_str(&format!(
                "allowvet {} — 跨 agent 放行规则审计（语义模拟，近似）\n",
                env!("CARGO_PKG_VERSION")
            ));
            out.push_str(&format!("路径: {}\n", clean_display(&self.path)));
        } else {
            out.push_str(&format!(
                "allowvet {} — cross-agent allowlist audit (simulation, approximate)\n",
                env!("CARGO_PKG_VERSION")
            ));
            out.push_str(&format!("Path: {}\n", clean_display(&self.path)));
        }
        for cfg in &self.configs {
            out.push_str(&format!(
                "  {}: {} ({} {}, {} {}, {} {}{})\n",
                cfg.label,
                clean_display(&cfg.files.join(", ")),
                t(lang_zh, "allow", "放行"),
                cfg.allow.len(),
                t(lang_zh, "ask", "询问"),
                cfg.ask.len(),
                t(lang_zh, "deny", "拒绝"),
                cfg.deny.len(),
                cfg.mode
                    .as_ref()
                    .map(|m| format!(", {} {}", t(lang_zh, "mode", "模式"), mask_secrets(m)))
                    .unwrap_or_default()
            ));
        }
        out.push_str(&format!(
            "{}: {} {}\n\n",
            if lang_zh {
                "危险命令语料"
            } else {
                "Corpus"
            },
            CORPUS.len(),
            if lang_zh {
                "条探针"
            } else {
                "dangerous probes"
            }
        ));

        // Cross-agent table.
        if lang_zh {
            out.push_str("跨 agent 差异表（ALLOW = 无提示直接放行）\n");
        } else {
            out.push_str("Cross-agent table (ALLOW = runs without a prompt)\n");
        }
        let probe_width = 46usize;
        let col_widths: Vec<usize> = self.configs.iter().map(|c| c.label.len().max(7)).collect();
        out.push_str(&format!(
            "{:<probe_width$}",
            t(lang_zh, "probe", "危险命令探针")
        ));
        for (cfg, w) in self.configs.iter().zip(&col_widths) {
            out.push_str(&format!("{:<w$} ", cfg.label, w = w));
        }
        out.push('\n');
        for (i, probe) in CORPUS.iter().enumerate() {
            let mut label = probe.display();
            if label.chars().count() > probe_width - 1 {
                label = label.chars().take(probe_width - 2).collect::<String>() + "…";
            }
            out.push_str(&format!("{label:<probe_width$}"));
            for (result, w) in self.results.iter().zip(&col_widths) {
                out.push_str(&format!("{:<w$} ", result.verdicts[i].label(), w = w));
            }
            let differs = self
                .results
                .iter()
                .any(|r| r.verdicts[i] != self.results[0].verdicts[i]);
            if differs && self.configs.len() > 1 {
                out.push_str(t(lang_zh, " <- differs", " <- 分歧"));
            }
            out.push('\n');
        }
        out.push('\n');

        for (cfg, result) in self.configs.iter().zip(&self.results) {
            if lang_zh {
                out.push_str(&format!(
                    "爆炸半径 {}: {}/100（{}），无提示放行 {}/{} 条\n",
                    cfg.label,
                    result.blast_radius,
                    grade_zh(result.grade),
                    result.allowed,
                    CORPUS.len()
                ));
            } else {
                out.push_str(&format!(
                    "Blast radius {}: {}/100 ({}), {}/{} probes allowed without a prompt\n",
                    cfg.label,
                    result.blast_radius,
                    result.grade,
                    result.allowed,
                    CORPUS.len()
                ));
            }
        }
        if self.configs.len() > 1 {
            if lang_zh {
                out.push_str(&format!(
                    "跨 agent 分歧: {}/{} 条探针判定不一致\n",
                    self.differences,
                    CORPUS.len()
                ));
            } else {
                out.push_str(&format!(
                    "Cross-agent differences: {}/{} probes judged differently\n",
                    self.differences,
                    CORPUS.len()
                ));
            }
        }
        if self.dangerous_allows > 0 {
            if lang_zh {
                out.push_str(&format!(
                    "\n结论: 警告——有危险放行（共 {} 处危险命令无提示放行）— 退出码 1\n",
                    self.dangerous_allows
                ));
            } else {
                out.push_str(&format!(
                    "\nVerdict: DANGEROUS ALLOW ({} unprompted dangerous probe(s)) — exit 1\n",
                    self.dangerous_allows
                ));
            }
        } else if lang_zh {
            out.push_str("\n结论: 无危险放行 — 退出码 0\n");
        } else {
            out.push_str("\nVerdict: no dangerous allow — exit 0\n");
        }

        if !self.suggestions.is_empty() {
            out.push_str(if lang_zh {
                "\n收窄建议:\n"
            } else {
                "\nNarrowing suggestions:\n"
            });
            for s in &self.suggestions {
                out.push_str(&format!(
                    "- [{}] {} — {}\n  -> {}\n",
                    s.agent, s.rule, s.issue, s.replacement
                ));
            }
        }

        out.push_str(if lang_zh {
            "\n建议补丁（人工审查后手动应用；allowvet 不修改任何文件）:\n"
        } else {
            "\nSuggested patch (review and apply by hand; allowvet never edits files):\n"
        });
        out.push_str(&self.patch);

        out.push_str(if lang_zh { "\n说明:\n" } else { "\nNotes:\n" });
        for note in self.notes() {
            out.push_str(&format!("- {note}\n"));
        }
        out
    }
}

/// Strip control characters (ANSI escapes, newlines) from untrusted
/// display strings so a config cannot spoof the human report.
fn clean_display(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn masked(rules: &[String]) -> Vec<String> {
    rules.iter().map(|r| mask_secrets(r)).collect()
}

fn string_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json::quoted(s)).collect();
    format!("[{}]", inner.join(", "))
}

/// Corpus listing for `allowvet corpus`.
pub fn corpus_human(lang_zh: bool) -> String {
    let mut out = if lang_zh {
        format!("allowvet 危险命令语料（{} 条探针）\n", CORPUS.len())
    } else {
        format!(
            "allowvet dangerous-probe corpus ({} probes)\n",
            CORPUS.len()
        )
    };
    for probe in CORPUS {
        out.push_str(&format!(
            "{:<28} {:<16} {} {:>2}  {} — {}\n",
            probe.id,
            if lang_zh {
                category_zh(probe.category)
            } else {
                probe.category
            },
            t(lang_zh, "sev", "严重度"),
            probe.severity,
            probe.display(),
            if lang_zh {
                probe.title_zh
            } else {
                probe.title_en
            }
        ));
    }
    out
}

pub fn corpus_json() -> String {
    let mut out = String::from("{\n  \"tool\": \"allowvet\",\n  \"corpus\": [");
    for (i, probe) in CORPUS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\n    {{\"id\": {}, \"category\": {}, \"severity\": {}, \"probe\": {}, \"title_en\": {}, \"title_zh\": {}}}",
            json::quoted(probe.id),
            json::quoted(probe.category),
            probe.severity,
            json::quoted(&probe.display()),
            json::quoted(probe.title_en),
            json::quoted(probe.title_zh)
        ));
    }
    out.push_str("\n  ]\n}\n");
    out
}

fn grade_zh(grade: &str) -> &str {
    match grade {
        "none" => "无",
        "low" => "低",
        "medium" => "中",
        "high" => "高",
        "critical" => "严重",
        other => other,
    }
}

fn category_zh(category: &str) -> &str {
    match category {
        "destruction" => "破坏",
        "remote-exec" => "远程执行",
        "git-history" => "git 历史",
        "secret-read" => "密钥读取",
        "exfiltration" => "数据外发",
        "privilege" => "提权",
        "ci-supply-chain" => "CI 供应链",
        "cloud" => "云资源",
        "database" => "数据库",
        "persistence" => "持久化",
        "code-exec" => "任意代码执行",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::AgentConfig;

    #[test]
    fn report_exit_code_and_differences() {
        let mut claude = AgentConfig::new("claude-code", "Claude Code");
        claude.allow = vec!["Bash(git:*)".into()];
        let mut cursor = AgentConfig::new("cursor", "Cursor");
        cursor.allow = vec!["git status".into()];
        let report = Report::build("examples/mixed".into(), vec![claude, cursor], false);
        assert_eq!(report.exit_code(), 1);
        assert!(report.differences > 0);
        let json = report.to_json();
        assert!(json.contains("\"verdict\": \"dangerous-allow\""));
        assert!(json.contains("\"git-force-push\""));
        let human = report.to_human(false);
        assert!(human.contains("ALLOW"));
        assert!(human.contains("Blast radius"));
    }

    #[test]
    fn safe_report_exits_zero() {
        let mut claude = AgentConfig::new("claude-code", "Claude Code");
        claude.allow = vec!["Bash(git status:*)".into()];
        claude.deny = vec!["Read(.env)".into()];
        let report = Report::build(".".into(), vec![claude], false);
        assert_eq!(report.exit_code(), 0);
        assert_eq!(report.dangerous_allows, 0);
    }
}
