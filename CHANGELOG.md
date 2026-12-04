# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.8.5] - 2026-12-04

### Added

- At startup the server checks that the share is writable (inside all
  sandboxes) and logs an error with the exact fix if it is not.
- Refused filesystem operations are logged with the operating-system reason
  and a fix: read-only file system (missing `ReadWritePaths=`), missing
  permission (`chown`), full disk or quota, blocked paths outside the share.
- `safedav check-config` also tests whether the share is writable.
- Prebuilt packages for each version are published as GitHub releases, with
  a `SHA256SUMS` file.

### Changed

- The license is MIT (LICENSE file added). It was previously declared as
  "MIT OR Apache-2.0" in `Cargo.toml` without a license file.

## [0.8.4] - 2026-12-04

### Added

- `[tls] enabled = false` serves plain HTTP, for trusted networks or behind a
  TLS reverse proxy. TLS stays on by default. A config without a `[tls]`
  section is rejected.

### Changed

- The systemd unit loads every file in `/etc/safedav/tls/` as a credential, so
  the directory may stay empty when TLS is off. Certificates must be copied
  there (symlinks are skipped) and are referred to as
  `$CREDENTIALS_DIRECTORY/tls_fullchain.pem` and `tls_privkey.pem`.

### Removed

- `server.allow_plain_http`. The server explains the replacement if an old
  config still uses it.

## [0.8.3] - 2026-12-04

First release.

- WebDAV server for one directory with HTTP Basic Auth and all settings and
  accounts in one config file.
- Confinement to the share: path normalization, cap-std
  (`openat2(RESOLVE_BENEATH)`), Landlock (no exec, no new sockets) and a
  hardened systemd unit.
- Argon2id password hashes, per-IP bans (IPv6 per /64), per-account locks,
  failure delay, bounded hash workers.
- TLS with rustls, including post-quantum key exchange.
- Atomic uploads, request size and connection limits, timeouts, security
  headers. `DELETE /` is refused.
- .deb packages for Debian 13 and Ubuntu 26.04.

[Unreleased]: https://github.com/sorrelfox/safedav/compare/v0.8.5...HEAD
[0.8.5]: https://github.com/sorrelfox/safedav/releases/tag/v0.8.5
