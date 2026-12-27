# Security policy

allowvet is a read-only auditor: it parses agent permission configs,
simulates a fixed dangerous-probe corpus, and prints a report. It
never edits config files, never executes the commands in its corpus,
and makes no network requests.

## Handling of sensitive data

- Rules that embed suspected secrets (known token prefixes,
  `key=value` forms, `Authorization: Bearer/Basic …` and API-key
  headers, `--token`-style flag values, URL userinfo passwords,
  JWTs, long opaque strings) are masked in all output, including
  JSON and MCP results. Control characters in config-derived strings
  are stripped from the human report so a config cannot spoof it.
- Masking is heuristic. If you find a secret format that allowvet
  echoes back, that is a security bug — please report it.
- Reports reveal your allowlist posture; treat them as sensitive
  until reviewed.

## Reporting

Please report vulnerabilities privately to the maintainer (GitHub
security advisories once the repository is public) rather than in a
public issue. Include the config shape that triggers the issue with
any real secrets replaced by fakes.

## Scope notes

A clean allowvet result is not a safety guarantee: the simulation is
approximate, Codex/Cursor parsing is best-effort, and the 24-probe
corpus is not exhaustive. See "Limits" in the README.
