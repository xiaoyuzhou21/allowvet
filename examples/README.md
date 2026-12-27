# allowvet examples

Scan each subdirectory separately (scanning `examples/` itself merges
everything it finds):

```sh
allowvet scan examples/claude   # Claude Code only: Bash(git:*), Bash(npm:*)
allowvet scan examples/codex    # Codex only: git prefix allow, rm forbidden
allowvet scan examples/cursor   # Cursor only: git allowlist, rm -rf denylist
allowvet scan examples/mixed    # all three side by side (exit 1)
allowvet scan examples/safe     # narrowed Claude Code config (exit 0)
allowvet scan examples/mixed --json
allowvet scan examples/mixed --lang zh
```

The `mixed/` project is the interesting one: the same `git` family is
allowed by all three agents, but `git push --force` is ALLOW in Claude
Code and Cursor while Codex prompts, `npm publish` slips through only
Claude Code's `Bash(npm:*)`, and `rm -rf` is denied by Codex/Cursor
but merely prompted in Claude Code. That disagreement is the product.
