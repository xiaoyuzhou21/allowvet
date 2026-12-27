# Contributing

Thanks for helping. allowvet is a small zero-dependency Rust CLI;
keep it that way unless there is a very good reason.

## Ground rules

- **Read-only forever.** allowvet must never edit a config file,
  execute a corpus command, or make network requests.
- **No secret echo.** Any new output path must pass rules through
  `mask_secrets`. Add a test with a fake secret.
- **Honest approximation.** If a change models an agent's semantics
  more (or less) faithfully, update the README "Limits" section in
  both languages in the same change.
- **Corpus changes are reviewed hard.** Each probe needs a concrete
  command/path, a category, a severity, and EN+ZH titles. The corpus
  is a fixed auditable list, not a fuzzing surface.

## Before sending a change

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
./target/release/allowvet scan examples/mixed   # expect exit 1
./target/release/allowvet scan examples/safe    # expect exit 0
```

New parsing shapes (especially Codex/Cursor) need a fixture under
`examples/` or a unit test with the exact config text, plus a note on
where that shape comes from.
