# Contributing

Use this repository for Routevet issues and pull requests. See
[Security](SECURITY.md) for confidential reports.

Build with Swift 6 on macOS 13 or later. Run `swift test` and
`swift build -c release`. Use synthetic routes, resolvers and process records
in tests. Avoid attaching raw reports. Explain which observed evidence changes
a verdict and include cases where evidence is missing.

Keep inspection read-only. New probes must respect offline mode and document
their destinations. Preserve JSON fields and exit codes or explain the migration.
CI tests the package and a test-only archive. Distribution credentials stay
outside pull requests.
