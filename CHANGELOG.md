# Changelog

## 0.1.4 — 2026-12-28

- 补齐 crates.io 元数据（`repository`）/ Added crates.io metadata (`repository`).

## 0.1.3 — 2026-12-28

- 新增 CI / pre-commit 门禁用法（感谢 @sapeyasapeya-create 的
  PR #4 关闭 issue #1；合并后修正了其中退出码说明——实际是
  `0` 干净 / `1` 危险放行 / `2` 错误——并同步中文 README）。
  仓库自带 `.pre-commit-hooks.yaml`（`id: allowvet`，默认
  `scan .`，可用 `args` 改路径），GitHub Actions 示例固定
  `--tag v0.1.3`。新增测试守住双语门禁章节、钩子定义与版本号
  一致，防文档漂移。模拟口径不变：仍是近似模拟。

- CI / pre-commit gate usage (thanks @sapeyasapeya-create, PR #4
  closing issue #1; exit-code wording corrected after merge —
  actual codes are `0` clean / `1` dangerous allow / `2` error —
  and the Chinese README synced). The repo now ships
  `.pre-commit-hooks.yaml` (`id: allowvet`, defaults to `scan .`,
  override via `args`); the GitHub Actions example pins
  `--tag v0.1.3`. A new test guards the bilingual gate sections,
  the hook definition and the version string against doc drift.
  Simulation stays approximate.

## 0.1.2 — 2026-12-28

- 语料 24 → 28 条：新增 `python3 -c` 借放行解释器执行任意代码
  （新分类 code-exec / 任意代码执行）、`gh repo delete` 删 GitHub
  仓库、`terraform destroy -auto-approve` 销毁基础设施、写
  `~/.zshrc` 持久化。README 中英、演示页、help、MCP 说明同步。
  模拟口径不变：仍是近似模拟，28 条不等于全部危险。

- Corpus 24 → 28 probes: arbitrary code via an allowlisted
  interpreter (`python3 -c`, new `code-exec` category),
  `gh repo delete`, `terraform destroy -auto-approve`, and writing
  `~/.zshrc` (persistence). README (EN/ZH), demo page, help and MCP
  descriptions synced. Simulation stays approximate; 28 probes are
  not "all danger".

## 0.1.1 — 2026-12-28

- 中文化：`--lang zh|en` 显式优先，未指定时默认跟随 locale
  （`LC_ALL` / `LC_MESSAGES` / `LANG` 含 `zh` 为中文，否则英文）。
  help、审计报告、收窄建议、建议补丁、说明、错误信息与 MCP 工具
  说明全覆盖双语；JSON 字段名保持英文不变。
- 离线演示页中文默认，新增 English 切换（全页文案、预设、建议、
  结论双语）。
- Release 说明改双语、中文在前；README 语言切换行醒目化。

- i18n: explicit `--lang zh|en` wins; otherwise the locale decides
  (`LC_ALL` / `LC_MESSAGES` / `LANG` containing `zh` means Chinese,
  otherwise English). Help, audit report, narrowing suggestions,
  suggested patch, notes, errors and MCP tool descriptions are fully
  bilingual; JSON field names stay English.
- Offline demo page defaults to Chinese with an English toggle
  (all copy, presets, suggestions and verdicts bilingual).
- Release notes are bilingual, Chinese first; README language-switch
  line made prominent.

## 0.1.0 — 2026-12-28

- `allowvet scan [path]`: auto-discover Claude Code
  `.claude/settings*.json`, Codex `.codex/config.toml` +
  `.codex/rules/*.rules` (best-effort), Cursor `.cursor/*.json`
  allowlists (best-effort); single config files also accepted.
- Built-in corpus of 24 dangerous probes simulated per agent
  (Claude deny > ask > allow with `Bash(cmd:*)` prefixes and
  wildcards; Codex forbidden > prompt > allow prefix rules plus
  approval/sandbox defaults; Cursor denylist > allowlist).
- Cross-agent difference table, severity-weighted blast-radius score
  per agent, narrowing suggestions (e.g. `Bash(git:*)` split into
  read-only subcommands) and diff-shaped suggested patch text.
  Patches are never applied automatically.
- `--json`, `--lang en|zh`, exit codes 0/1/2.
- Suspected secrets inside rules are masked in all output.
- `allowvet corpus` lists the probe corpus.
- `allowvet mcp`: MCP server over stdio with a `scan_allow` tool.
- Agent Skill (`skills/allowvet/SKILL.md`), Chinese offline demo
  (`demo/index.html`), examples for all three agents plus a safe
  config, CI and 5-platform release workflows with SHA256SUMS.
- Zero dependencies.
- Independent-audit hardening (pre-release): secret masking covers
  Bearer/Basic/API-key headers, flag values, URL userinfo and JWTs
  (previously only token prefixes / `key=value`); malformed Claude
  `permissions` shapes and malformed Cursor allowlists are errors
  (exit 2), never a silent clean report; Claude plan mode no longer
  lets allow rules resurrect execution and dontAsk denies ask rules;
  Codex read-only sandbox caps prefix allows for mutation/network
  probes but not pure reads; Cursor auto-run mode is modeled;
  commented-out Codex rules are ignored and a justification
  parenthesis cannot flip prompt to allow; single-file scans reject
  unrecognizable `.toml`/`.rules` files; Cursor JSONC is tolerated;
  JSON nesting is depth-bounded and duplicate keys are last-wins;
  MCP wrong-typed `path` is invalid-params instead of scanning the
  current directory.
