# Changes

## 0.1.1 — 2026-12-22  Source-only release. Build with Swift 6 on macOS 13 or later.

- Explain physical-interface traffic before the first live check.
- Distinguish direct reachability, disabled PF and observed IPv4 rules.
- Remove the promotional link from terminal reports.
- Require signing and notarization for distribution archives.
- Keep JSON schema 1 and existing exit codes. Human-readable findings changed.

## 0.1.0

Initial macOS diagnostics release. The original arm64 archive was ad hoc
signed. Prefer a reviewed source build over that archive for privileged use.
