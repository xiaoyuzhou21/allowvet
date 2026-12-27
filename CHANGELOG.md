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
