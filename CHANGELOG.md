# Changelog

## [0.2.0] — 2026-12-01

- Allow a cluster to select its own installed `tsh` binary. Recognize Teleport's combined security-key/OTP prompt and the terminal queries that precede the password prompt in `tsh` 18.11.10.
- Publish the initial configuration atomically so concurrent starts see a complete file and preserve any existing configuration.
- Scan frequently requested KeePass groups once when preparing a batch. Duplicate entries still produce an error, and successful logins keep their configuration order.
- Keep terminal and Keychain password input in a single bounded buffer. Fix a race between closing the child terminal and changing its echo settings during cancellation.
- Require Go 1.27.4 for builds and update `x/crypto` to 0.59.0 and `x/sys` to 0.50.0.

## [0.1.6] — 2026-11-02

- Preserve cluster selection when `FZF_DEFAULT_OPTS` or `FZF_DEFAULT_OPTS_FILE` sets `--accept-nth`. Keep compatibility with fzf older than 0.60 without an extra process on newer versions.
- Clear the duplicate decrypted KeePass XML payload after loading the database. Parsed entries remain available for login preparation; the raw payload is no longer retained for the login batch.
- Update the YAML library to 3.0.6, which preserves a literal `<<` map key when encoding YAML.
- Rewrite the README's first-run steps with a cross-platform example, optional Keychain setup, per-cluster timeout behavior, and new iTerm2 screenshots with demo data. Document credential ownership and cleanup in code comments.

## [0.1.5] — 2026-10-25

- Reject malformed or repeated TOTP parameters and invalid Base32 secrets before starting a login. Explicit invalid periods no longer silently become 30 seconds; Steam codes are rejected.
- Parse TOTP settings once. On an Apple M2 Max with Go 1.27.3, ten benchmark runs showed 83–85% less parsing time and 95–96% fewer allocated bytes. These figures measure settings parsing, not the complete login.
- Preserve the original login error when cleaning up `tsh`, including invalid OTP input and repeated password prompts.
- Reject terminal control characters in KeePass credentials and cluster labels before they can alter terminal input or display.
- Reject FIFO and other special files immediately when opening configuration or KeePass databases. KeePass database symlinks remain supported.
- Bound waiting for inherited `fzf` output pipes after cancellation or exit. Enforce single-selection output despite conflicting `FZF_DEFAULT_OPTS`; reject ambiguous responses.
- Update `gokeepasslib` to 3.7.1, including fixes for panics on truncated databases, `x/crypto` to 0.58.0, and `x/sys` to 0.49.0.
- Require Go 1.27.3 or newer for source builds. Refresh gosec, govulncheck, and golangci-lint versions in CI.

Earlier release notes are available in [GitHub Releases].

[0.2.0]: https://github.com/kuyantus/tshc/compare/v0.1.6...v0.2.0
[0.1.6]: https://github.com/kuyantus/tshc/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/kuyantus/tshc/compare/v0.1.4...v0.1.5
[GitHub Releases]: https://github.com/kuyantus/tshc/releases
