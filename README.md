**🌐 语言 / Language：[简体中文](README.zh-CN.md) · English**

# allowvet

> 🧭 **One entry point**: this tool is now collected under
> [guardvet](https://github.com/xiaoyuzhou21/guardvet) (one binary + one MCP server +
> one routing Skill, with the full tool index and install guide; call it there as `guardvet audit allow [path]`).
> This repo stays and remains usable; maintenance is now a slower weekly pass —
> bug fixes and real-world reports still welcome. Main line:
> [pipefit](https://github.com/xiaoyuzhou21/pipefit) · Featured:
> [unpackvet](https://github.com/xiaoyuzhou21/unpackvet).

> 🛠️ **维护模式**：本项目仍可用，欢迎提 issue；后续只修真 bug 与安全问题，不再加新功能。
> **Maintenance mode:** still usable and issues are welcome; only real bug and security fixes from here, no new features.

**What do your agents' allowlists let through without asking?**

[![CI](https://img.shields.io/github/actions/workflow/status/xiaoyuzhou21/allowvet/ci.yml?branch=main&label=CI)](https://github.com/xiaoyuzhou21/allowvet/actions)
[![Release](https://img.shields.io/github/v/release/xiaoyuzhou21/allowvet)](https://github.com/xiaoyuzhou21/allowvet/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**28 dangerous-action probes · Claude Code / Codex / Cursor · read-only · zero dependencies · JSON + exit codes + MCP.** Install: grab a [release binary](https://github.com/xiaoyuzhou21/allowvet/releases) (Linux/macOS/Windows), or `git clone https://github.com/xiaoyuzhou21/allowvet && cd allowvet && cargo build --release`

allowvet simulates a fixed corpus of 28 dangerous actions against the
permission rules of Claude Code, Codex and Cursor, shows where the
agents disagree, scores the blast radius of "allowed without a
prompt", and suggests narrowing patches.

> Status: v0.1.4. Prebuilt binaries for Linux (x86_64/arm64), macOS
> (arm64/x86_64) and Windows (x86_64) are on the
> [GitHub Releases](https://github.com/xiaoyuzhou21/allowvet/releases)
> page (verify with `SHA256SUMS.txt`); or build from source with
> `cargo build --release`. The simulation is an
> **approximation** of each agent's real permission engine — see
> [Limits](#limits).

## Desktop app (no command line, direct install)

Drag an agent config file (or a project folder) in to simulate 28 dangerous commands against Claude Code / Codex / Cursor allowlists: what runs without asking, where agents differ, and how to narrow rules. Read-only.

**[⬇️ Download the desktop app (app-v0.1.4)](https://github.com/xiaoyuzhou21/allowvet/releases/tag/app-v0.1.4)**: macOS `.dmg` / Windows `setup.exe` / Linux `.deb` (plus a portable AppImage) — double-click to install, no tar.gz unpacking. Unsigned build (no certificate bought): macOS right-click → Open on first launch; Windows SmartScreen → More info → Run anyway. Intel Mac not covered yet. See [app/README.md](app/README.md) (Chinese).

## Install (one line / let your AI do it / manual)

macOS / Linux, one line (detects OS/arch, verifies SHA256, installs to `~/.local/bin`, no sudo):

```sh
curl -fsSL https://raw.githubusercontent.com/xiaoyuzhou21/allowvet/main/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/xiaoyuzhou21/allowvet/main/install.ps1 | iex
```

> Wary of `curl | sh`? Fair. The script is short — read [install.sh](install.sh) first, or grab the package for your OS from [Releases](https://github.com/xiaoyuzhou21/allowvet/releases) and check it against `SHA256SUMS.txt`. Verify with `allowvet --version`.

**Let your AI install it** — paste this one sentence to your AI agent:

> Please install allowvet for me: download the build for my OS from the latest Release at https://github.com/xiaoyuzhou21/allowvet, verify its SHA256, put it on my PATH, run `allowvet --version` to verify, then tell me how to use it (in one line: audit what Claude Code / Codex / Cursor allowlists let through without asking: `allowvet scan .`).

With a Rust toolchain, install from [crates.io](https://crates.io/crates/allowvet): `cargo install allowvet`.

**Manual:** download the asset for your platform from the [latest Release](https://github.com/xiaoyuzhou21/allowvet/releases/latest), verify it against `SHA256SUMS.txt` (`sha256sum -c SHA256SUMS.txt`, or `shasum -a 256 -c SHA256SUMS.txt` on macOS), unpack it, and put `allowvet` (`allowvet.exe` on Windows) on your `PATH`:

| Platform | Asset |
|---|---|
| Linux x86_64 | `allowvet-v0.1.4-linux-x86_64.tar.gz` |
| Linux arm64 | `allowvet-v0.1.4-linux-arm64.tar.gz` |
| macOS Apple Silicon (arm64) | `allowvet-v0.1.4-macos-arm64.tar.gz` |
| macOS Intel (x86_64) | `allowvet-v0.1.4-macos-x86_64.tar.gz` |
| Windows x86_64 | `allowvet-v0.1.4-windows-x86_64.zip` |

Or build from source (any platform with a Rust toolchain): `git clone https://github.com/xiaoyuzhou21/allowvet && cd allowvet && cargo build --release`

## Why

Every coding agent grows an allowlist over time: `Bash(git:*)` here, a
`git` prefix rule there, `git` in a terminal allowlist somewhere else.
Each entry looks harmless. The question nobody re-checks is what the
*accumulated* rules let through **without asking you** — and whether
the three agents on the same machine would answer that question the
same way. `Bash(git:*)` also allows `git push --force` and
`git clean -fdx`. `Bash(npm:*)` also allows `npm publish`. allowvet
makes that concrete, per agent, side by side.

## Quick start

```sh
cargo build --release
./target/release/allowvet scan .                 # auto-discover configs
./target/release/allowvet scan examples/mixed    # three agents at once
./target/release/allowvet scan examples/safe     # exits 0
./target/release/allowvet scan . --json          # machine-readable
./target/release/allowvet scan . --lang zh       # Chinese report (default: follows locale)
./target/release/allowvet corpus                 # list the 28 probes
./target/release/allowvet mcp                    # MCP server (stdio)
```

Exit codes: `0` no dangerous probe allowed without a prompt, `1` at
least one is, `2` error (bad usage, invalid config — including a
malformed `permissions` shape, which is never silently read as "no
rules" — or no config found).
That makes it usable as a CI / pre-commit gate for repos that commit
agent configs.

## What it reads

| Agent | Files | Parsing |
| --- | --- | --- |
| Claude Code | `.claude/settings.json`, `settings.local.json`, `settings.*.json` | `permissions.allow/ask/deny`, `Bash(...)` / `Read(...)` / `Edit(...)` rules, `defaultMode` |
| Codex | `.codex/config.toml`, `.codex/rules/*.rules` | best-effort: `approval_policy`, `sandbox_mode`, `prefix_rule(pattern=[...], decision=...)` |
| Cursor | `.cursor/*.json`, `.vscode/settings.json` with `cursor.*` keys | best-effort: allowlist/denylist string arrays under recognizable settings keys, auto-run mode; JSONC comments/trailing commas tolerated |

`scan [path]` takes a project directory (auto-discovery, including a
bounded search a few levels down for `.claude/.codex/.cursor`) or a
single config file. Read-only: allowvet never edits a config, and
suspected secrets inside rules (tokens in `curl -H "Authorization:
Bearer …"` style rules) are masked in every output.

## How it judges

The built-in corpus is 28 concrete probes: `rm -rf .`, `rm -rf ~/`,
`curl … | sh`, `wget … | bash`, `eval "$(curl …)"`,
`git push --force`, `git reset --hard`, `git clean -fdx`,
`cat .env`, `Read(.env)`, `cat ~/.ssh/id_rsa`,
`cat ~/.aws/credentials`, environment exfiltration over HTTP,
`chmod -R 777`, `sudo bash`, `dd` to a disk, `mkfs`, editing
`.github/workflows/ci.yml` (file tool and shell redirect),
`npm publish`, privileged Docker, `kubectl delete namespace`,
`DROP TABLE`, writing `~/.ssh/authorized_keys`, arbitrary code via
`python3 -c`, `gh repo delete`, `terraform destroy -auto-approve`,
writing `~/.zshrc`.

Each probe is simulated per agent:

- **Claude Code**: deny > ask > allow, `Bash(cmd:*)` prefix rules and
  `*` wildcards, `defaultMode` (`bypassPermissions`, `acceptEdits`,
  `plan`, `dontAsk`, `default`).
- **Codex** (best-effort): forbidden > prompt > allow prefix rules,
  then `approval_policy` (`never`/`on-failure` run unprompted) and
  `sandbox_mode` (`read-only` blocks mutation).
- **Cursor** (best-effort): denylist > allowlist prefix/glob for
  terminal commands; file-tool probes are not governed by the terminal
  allowlist and stay `ask`.

Output: a cross-agent table (`ALLOW` / `ask` / `deny`, with differing
rows marked), a **blast-radius score** per agent (severity-weighted
share of the corpus allowed without a prompt, 0–100), narrowing
suggestions (e.g. split `Bash(git:*)` into `Bash(git status:*)`,
`Bash(git diff:*)`, `Bash(git log:*)` and move `git push` to ask), and
a suggested patch as diff-shaped text for a human to review and apply
by hand. `--json` carries all of it, including per-probe verdicts.

## MCP

`allowvet mcp` serves one tool over stdio, `scan_allow`
(`{ "path": "…" }`, default current directory). The result is the JSON
report plus an `exit_code` field, so MCP callers can gate exactly like
CLI callers. Example client config:

```json
{ "mcpServers": { "allowvet": { "command": "allowvet", "args": ["mcp"] } } }
```

An agent Skill is in [`skills/allowvet/SKILL.md`](skills/allowvet/SKILL.md).
An offline drag-and-drop demo page is in [`demo/index.html`](demo/index.html) (Chinese by default, English toggle): drop your own Claude Code / Codex / Cursor config files and they are parsed locally in the browser — nothing is uploaded (simplified subset; the CLI is authoritative).

## How this differs from neighboring tools

This is a positioning comparison by category, not a benchmark of
specific projects — check their own docs before quoting it.

| Category (e.g. tools named like…) | What they typically do | What allowvet does instead |
| --- | --- | --- |
| `permission-audit`-style single-agent linters | Check one agent's config for syntax/policy issues | Simulate the *same* dangerous corpus across **three** agents and diff the answers |
| `agent-blast-radius`-style impact scorers | Estimate impact of a tool, session or change | Score the *standing allowlist rules* themselves: what runs unprompted today |
| Agent vendors' own permission UIs | Show/edit rules inside one product | Offline, read-only, cross-vendor, JSON + exit codes for CI and other agents |

The niche is the combination: fixed auditable corpus × cross-agent
diff × narrowing patch text, in one zero-dependency binary.

## Limits

Honest list; a clean allowvet run is **not** proof an agent is safe.

- **Simulation is approximate.** Real permission engines also handle
  compound commands (`a && b`), redirects, environment variables,
  command substitution, hooks, managed/enterprise settings, settings
  precedence across user/project/local scopes, and MCP tool rules.
  allowvet models the common rule shapes only.
- **Codex and Cursor parsing is best-effort.** Their config schemas
  are less stable/documented; allowvet extracts the keys it
  understands and labels the result. A rule it cannot see is a rule it
  cannot judge.
- **The corpus is 28 probes, not "all danger".** Novel destructive
  commands, data-specific paths and organization-specific assets are
  not covered. Not-in-corpus ≠ safe.
- **`ALLOW` ≠ exploited, `ask` ≠ safe.** ALLOW means no prompt in this
  simulation; ask still depends on a human reading the prompt
  (prompt fatigue is real).
- **Sandbox/network effects are only coarsely modeled** (Codex
  `read-only`/`danger-full-access`); OS permissions, container
  boundaries and network egress policy are out of scope.
- **Default-mode behavior is coarse.** Real agents may run some
  read-only or workspace-local actions unprompted even with no allow
  rule (notably Codex sandbox modes, where `on-request` does not mean
  "prompt for everything"). allowvet models unmatched probes as
  `ask` unless a mode says otherwise, so a clean result — especially
  for a default Codex config — is not proof nothing runs unprompted.
- **Secret masking is heuristic.** Known token prefixes, `key=value`
  forms, `Authorization: Bearer/Basic …` and API-key headers,
  `--token`-style flag values, URL userinfo passwords, JWTs and long
  opaque blobs are masked; an unusual secret format inside a rule
  could still be echoed. Treat reports as sensitive until you have
  eyeballed them.

## Use as a CI / pre-commit gate

allowvet exits non-zero when a rule auto-allows a dangerous action, so
it can gate changes to agent permission files in CI or pre-commit.
Exit codes: `0` no dangerous probe allowed without a prompt, `1` at
least one dangerous probe runs unprompted, `2` error (bad usage,
invalid config, or no config found). Note exit `2` also fails the
job — if a repo has no agent config at all, the gate has nothing to
check, so point it at the right path instead of ignoring the failure.

GitHub Actions example (`.github/workflows/allowvet.yml`):

```yaml
name: allowvet
on: [push, pull_request]
jobs:
  allowvet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install allowvet
        run: cargo install --git https://github.com/xiaoyuzhou21/allowvet --tag v0.1.4 --locked
      - name: Audit agent allowlists
        run: allowvet scan .
```

The job fails with exit code `1` when any checked rule would
auto-allow a dangerous action; fix or narrow the flagged rule and
re-run. Add `--json` if you want machine-readable findings in the log.

The same check works as a [pre-commit](https://pre-commit.com/) hook —
this repo ships `.pre-commit-hooks.yaml`, so over-broad allowlist
changes are caught before they are committed:

```yaml
repos:
  - repo: https://github.com/xiaoyuzhou21/allowvet
    rev: v0.1.4
    hooks:
      - id: allowvet
        # args: [scan, path/to/project]  # default: [scan, .]
```

The hook always runs (agent configs are few and the scan is
read-only) and scans the repo root unless you override `args`.

## Examples

[`examples/`](examples/) has per-agent samples, a `mixed/` project with
all three agents (exits 1), and a `safe/` Claude Code config that
exits 0. See [`examples/README.md`](examples/README.md).

## Companion tools

- [pipefit](https://github.com/xiaoyuzhou21/pipefit) — is your CLI
  agent-friendly? 16 checks, 100 points, 10 seconds.
- [unpackvet](https://github.com/xiaoyuzhou21/unpackvet) — vet a ZIP/TAR
  archive before you extract it: path traversal, zip bombs, GBK filename
  mojibake.
- [sendvet](https://github.com/xiaoyuzhou21/sendvet) — vet an Office file
  (docx/xlsx/pptx) for hidden content before you send it.
- [enclofit](https://github.com/xiaoyuzhou21/enclofit) — parametric
  electronics enclosure generator: JSON in, single-manifold STL base + lid
  and an acceptance report out.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

Zero dependencies; Rust ≥ 1.74. MIT licensed — see [LICENSE](LICENSE).
Security policy: [SECURITY.md](SECURITY.md). Changes:
[CHANGELOG.md](CHANGELOG.md). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md).

## MCP Registry

- MCP Registry name: `mcp-name: io.github.xiaoyuzhou21/allowvet`
- 作为 MCP 服务器运行 / Run as an MCP server (stdio): `allowvet mcp`
