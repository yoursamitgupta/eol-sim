# Security Policy

## Zero-Egress & Sandbox Isolation Guarantee

`dep-sim` is built for regulated and air-gapped enterprise environments:
- **Zero network egress:** Lockfiles, source code, and test outputs never leave your machine or CI runner. Custom internal OSV/CVE feeds can be supplied locally via `--advisories`.
- **Non-destructive isolation:** Upgrade simulations execute inside detached temporary `git worktree` directories that are automatically removed after diff capture; your working branch is never mutated.
- **No shell injection:** All subprocess invocations (`git`, user-supplied test commands) are executed directly via argument lists (`std::process::Command`), never via `sh -c`.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.
Report privately via GitHub Security Advisories or email `security@example.com`. We aim to acknowledge reports within 48 hours and ship a verified fix within 7 days.
