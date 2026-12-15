# Architecture

## Design Goals

1. **Zero target-repo runtime collision:** Legacy codebases frequently pin old Node.js, Python, or JVM versions. Shipping as a single static Rust binary guarantees `dep-sim` works cleanly on any machine or CI runner.
2. **Safe experimentation:** Simulations always run inside a detached temporary `git worktree` and clean up automatically—even if tests fail.
3. **Deterministic & offline-first:** Built-in advisory matching and codemods run in microseconds with zero cloud dependencies.

## Modules

- `src/semver.rs` — Zero-dependency loose SemVer parser, comparator, and bump classifier (`Patch`, `Minor`, `Major`).
- `src/parsers.rs` — Multi-ecosystem lockfile and runtime parser:
  - Node.js (`package.json`, `package-lock.json` v1/v2/v3, `.nvmrc`, `.node-version`)
  - Python (`requirements.txt`, `pyproject.toml`, `.python-version`)
  - Java/Maven (`pom.xml`)
  - Rust (`Cargo.lock`)
  - Containers (`Dockerfile` `FROM` base images)
- `src/advisories.rs` — Embedded EOL & CVE advisory engine (`RiskLevel`: `Medium`, `High`, `Critical`, `Eol`) with support for local `--advisories <file.json>` enterprise overlays.
- `src/codemods.rs` — Deterministic breaking-change codemod packs (`pydantic-v1-to-v2`, `express-4-to-5`, `javax-to-jakarta`, `node-buffer-url`) with `--dry-run` preview.
- `src/sandbox.rs` — Isolated `git worktree` simulator: runs baseline tests, applies manifest bumps, runs post-upgrade tests, triggers targeted codemods on failure, re-tests, captures unified `git diff`, and removes the temporary worktree.
- `src/report.rs` — Renders CLI tables and Markdown PR summaries with embedded minimal diffs.
