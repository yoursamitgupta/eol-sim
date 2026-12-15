# Contributing to `eol-sim`

Contributions of new lockfile parsers, EOL/CVE advisory rules, and deterministic codemod packs are very welcome!

## Development Setup

```bash
git clone https://github.com/example/eol-sim.git
cd eol-sim
cargo test
cargo clippy --all-targets
```

## Guidelines

- Keep all tests hermetic using `tempfile::tempdir()`—never depend on host paths or external network access.
- Never execute subprocesses through a shell string; always pass explicit argument lists to `std::process::Command`.
- Run `cargo fmt --check`, `cargo clippy --all-targets`, and `cargo test` before opening a PR.
