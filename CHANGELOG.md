# Changelog

## 0.1.0 — unreleased (local prototype)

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
