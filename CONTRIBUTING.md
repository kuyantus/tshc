# Contributing

Use Go 1.27.4 or newer, with the latest security fixes for your Go release.
From a checkout, run:

```bash
go test -race -shuffle=on ./...
go vet ./...
golangci-lint run ./...
go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0 -exclude-dir=.agents ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
go mod tidy -diff
```

Tests use synthetic credentials and local executable fixtures. They do not
need a Teleport server or access to your saved Keychain passwords. The macOS
permission dialog needs a separate manual check
with a disposable Keychain item; the unit tests check the command arguments.

Keep changes focused and use Conventional Commits, for example
`fix(keychain): require confirmation for new items`. CI runs on macOS and
Linux, tests the minimum Go version and the current stable version, and pins
third-party actions to commit SHAs. Keep the adjacent version comments when
updating those pins; Dependabot is configured to propose updates.

Write code comments in English. Explain non-obvious decisions, security
constraints, resource ownership, and compatibility requirements. Use Go doc
comments for exported symbols; avoid comments that only restate the code.

## Release procedure

1. Run the checks above on the release commit. Review the CI results for both
   supported operating systems and Go versions.
   On a macOS machine with Homebrew `fzf` and Teleport `tsh` installed, exercise
   startup with a synthetic cluster (no Keychain or Teleport server access):

   ```bash
   CGO_ENABLED=0 go test -tags=integration -run 'TestSelectTeleportWithHomebrewFZF|TestApplicationWithInstalledExecutables' -v .
   ```

   Confirm both tests pass rather than skip. They must use the installed `fzf`
   and validate the installed `tsh` with no extra trust configuration, stopping
   before reading credentials.

   For changes to the `tsh` prompt exchange, run the regression tests on
   both platforms. Check a local password-and-OTP login with an older client
   and a current client in disposable Teleport clusters of matching versions.
   Use a synthetic user and verify its identity with `tsh status` after login.
   Keep the prompt text and any leading terminal queries in the test fixtures.
2. Build release binaries with a supported, patched Go toolchain. Check each
   binary's toolchain with `go version -m /path/to/binary`; changing `go.mod`
   or updating your local compiler does not repair existing binaries.
3. Check the author, committer and signing key in the release checkout and
   the Homebrew tap. Git reads the SSH transport key and signing key from
   separate settings. Use repository-local settings when sharing a machine
   with other projects. Check the release commit signature before tagging.

   ```bash
   git var GIT_AUTHOR_IDENT
   git var GIT_COMMITTER_IDENT
   git config --show-origin --get gpg.format
   git config --show-origin --get user.signingkey
   git verify-commit HEAD
   ```

   Create an annotated, signed
   tag for the new version and verify its signature before publishing:

   ```bash
   git tag -s vX.Y.Z -m "Release vX.Y.Z"
   git verify-tag vX.Y.Z
   ```

   Replace `vX.Y.Z` with the actual version. A signed commit does not sign the
   tag pointing to it. Verification also requires trusting the maintainer's
   signing key through the configured Git signing backend.
4. Check archive entries for local paths and machine-specific metadata.
   Set numeric owner and group IDs to zero, leave owner and group names empty
   and omit extended attributes. Verify the extracted files against the
   build outputs and generate checksums for the final archives.
5. Publish the verified tag and any rebuilt artifacts through the normal
   release process. Record the toolchain version used for binary builds.

Do not replace published tags to add signatures retroactively. Existing
unsigned releases remain unsigned; use a new signed tag for the next release.
