# Security policy

safedav is built to expose one directory to the network and nothing else, so
any way around that is treated as a serious bug.

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report it privately through GitHub instead: on the repository page, open the
**Security** tab and choose **Report a vulnerability**. Only the maintainer can
see the report.

Helpful details:

* safedav version (`safedav --version`) and distribution
* the relevant part of the configuration (without password hashes)
* how to reproduce it, e.g. a `curl` command
* what happens and what you expected

This is a personal project maintained on a best-effort basis. You will get a
reply as soon as possible. Once a fix is released, the issue is published as a
GitHub security advisory, with credit if you want it.

## What counts as a vulnerability

Examples of what is in scope:

* reading, writing or listing anything outside the configured `root`
  (path tricks, symlinks, encodings, COPY/MOVE destinations, …)
* getting access without valid credentials, or getting around the
  brute-force protection (IP bans, account locks)
* finding out which accounts exist
* making the server execute code, or getting script to run in a browser
  through served files
* crashing or exhausting the server despite the configured limits

Not in scope:

* anything an authenticated user can do inside the share. Every account has
  full access there by design.
* traffic being readable when TLS is switched off (`[tls] enabled = false`)
* weak passwords chosen by the administrator

The protective layers are described in the README under *Security model*.
