# Releasing Routevet

Use the standalone repository as the source of record. Downstream copies
should import an entire tagged tree and record its commit and tree IDs.
Compare the imported directory's Git tree ID with `git rev-parse HEAD^{tree}`
at that tag. Submit changes upstream first.

1. Update the version in Sources/RouteVetCore/Models.swift and date the
   changelog. Commit the changes. Require green macOS CI on that exact commit.
2. For local QA, run `packaging/release.sh "$TMPDIR/routevet-qa" --test-only`.
   Never upload test-only archives or their generated formulas.
3. For distribution, use a clean standalone checkout on Apple Silicon.
   Set ROUTEVET_SIGN_IDENTITY to the full Developer ID Application certificate
   name and ROUTEVET_NOTARY_PROFILE to an existing notarytool Keychain profile.
   Run `packaging/release.sh "$TMPDIR/routevet-dist"` without test flags.
   The script submits the signed payload to Apple and checks the ticket online
   on the extracted executable. A tarball carries no stapled ticket.
4. In a clean macOS guest, verify a quarantined download, checksum, signature,
   online notarization, version and offline JSON output. Verify the generated
   formula against the final asset before distributing it through a tap.
5. Tag the tested commit with v followed by the version. Publish its archive
   and SHA-256 sidecar together. Include the commit, Apple signing team,
   checksum and changelog in the release notes. Keep the submission receipt.
   Verify a fresh public download before announcing it.

If signing is unavailable, publish source only and omit binary installation
instructions and formulas. Never replace an existing release asset in place.
