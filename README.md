# eol-sim

**End-of-Life (EOL) & dependency upgrade simulator with isolated `git worktree` sandboxing and deterministic codemods — in an 896 KB Rust binary.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange.svg)](Cargo.toml)
[![Zero-Egress](https://img.shields.io/badge/Network-Zero--Egress-brightgreen.svg)](SECURITY.md)

## The Problem (Or: Why Dependabot PRs Die Unmerged in Your Inbox)

Nearly half of engineering teams burn 50%+ of their cycles keeping legacy Node, Python, and Java services alive for DORA / SOC2 compliance audits. You know the drill: an automated bot opens 14 version-bump PRs on Friday afternoon, 9 of them break the build on major API changes (Pydantic v1 → v2, Express 4 → 5, Spring Boot 2 → 3 `javax` → `jakarta`), and everyone quietly ignores the PR tab until audit week.

**`eol-sim`** flips the script:
1. **Scans lockfiles & runtime pins offline** (`package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `pom.xml`, `Cargo.lock`, `.nvmrc`, `.python-version`, `Dockerfile`) against a curated EOL + CVE database (plus your own custom JSON feed).
2. **Simulates upgrades in a disposable `git worktree`** — never touching your active working tree or colliding with the repo's legacy Node/Python/Java toolchain.
3. **Recovers broken upgrades automatically** by applying deterministic breaking-change codemods and re-running your existing test suite until GREEN, outputting a **verified minimal `.patch` + Markdown PR report**.

---

## Real Measured Benchmarks

Measured on Apple Silicon (`cargo build --release`, LTO + strip, 5,000 iterations via `eol-sim bench` and live `eol-sim demo`):

| Metric | Typical Manual / Bot Workflow | **`eol-sim` (Rust)** |
| :--- | :--- | :--- |
| **Multi-Lockfile EOL + CVE Scan (p50 / p99)** | 500 ms – 4 s (Node/Python scanners) | **46.75 µs / 57.00 µs** |
| **Full Worktree Upgrade + Codemod + Test Loop** | 20–90 min manual debugging | **62 ms** (demo repo) |
| **Working Tree Side Effects** | Dirty branches / broken local env | **0 (isolated `git worktree`)** |
| **Static Binary Size** | Requires matching Node/Python runtime | **896 KB** |
| **Network Egress** | Sends lockfiles to third-party SaaS | **0 bytes (100% offline)** |

---

## 60-Second Quickstart

```bash
# Build from source (single static binary — zero runtime conflicts with legacy repos)
cargo build --release

# 1. Watch a live end-to-end EOL upgrade + breaking test + auto-codemod recovery
./target/release/eol-sim demo

# 2. Scan any repository for EOL runtimes & CVEs (CI/CD DORA gate)
./target/release/eol-sim scan ./my-legacy-service --fail-on eol

# 3. Simulate upgrades inside an isolated git worktree and export a verified patch
./target/release/eol-sim simulate ./my-legacy-service \
  --apply-codemods \
  --output-patch verified-upgrade.patch \
  -- pytest
```

---

## Architecture

```text
  Legacy Repository (Node / Python / Java / Rust)
         │  read-only scan (~47 µs p50)
         ▼
  ┌──────────────────────────────────────────────────────────┐
  │  eol-sim (Rust Single Binary, 896 KB)                    │
  │  1. Multi-Ecosystem Lockfile & Runtime Parser            │
  │  2. Offline EOL + CVE Advisory Matcher (+ custom JSON)   │
  │  3. Detached `git worktree` Sandbox                      │
  │     ├─ Baseline test run                                 │
  │     ├─ Manifest version bumps                            │
  │     ├─ Post-upgrade test run                             │
  │     └─ On failure: Deterministic Codemod -> Re-test      │
  │  4. Verified Minimal Unified Diff + PR Markdown Report   │
  └──────────────────────────────────────────────────────────┘
         │  auto-cleans worktree; active repo stays untouched
         ▼
  verified-upgrade.patch + Compliance Audit Report
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for supported ecosystems, codemod packs, and custom advisory overlays.

---

## Security & Governance

- **Zero-Egress Guarantee:** See [SECURITY.md](SECURITY.md)
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md)
- **Code of Conduct:** See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License:** Apache-2.0 ([LICENSE](LICENSE))
