# safedav

[![CI](https://github.com/sorrelfox/safedav/actions/workflows/ci.yml/badge.svg)](https://github.com/sorrelfox/safedav/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)

A small, hardened WebDAV server for Linux (Debian 13, Ubuntu 26.04), written in Rust.

* Serves exactly **one directory**. Every authenticated account has full access
  inside it (read, write, create, delete, move, copy, lock) and **no access to
  anything outside it**.
* HTTP **Basic Auth** with Argon2id password hashes. All settings and accounts
  live in one config file.
* Runs as a systemd service under its own unprivileged user.

## Security model

### No way out of the shared folder

The confinement does not depend on one check. It has four independent layers,
and each would be enough on its own:

| Layer | What it does |
|---|---|
| Path normalization | dav-server rejects `..` above `/`, NUL bytes, encoded separators and raw non-ASCII bytes. safedav checks each path again and allows plain names only. |
| `cap-std` (`openat2(RESOLVE_BENEATH)`) | Every file operation is resolved **by the kernel**, relative to a handle on the root directory. Absolute paths, `..` escapes, symlinks that point outside and `/proc` magic links all fail. There are no `starts_with(root)` string checks that could be tricked, and no TOCTOU races. |
| Landlock | Before any request is handled, the process locks itself in: file access only beneath the root, **no `execve` of any file at all**, no new TCP binds/connects, no signals to other processes. This also holds if a library bug were exploited. |
| systemd sandbox | Read-only OS (`ProtectSystem=strict`), the share is the only writable path and is mounted `noexec`, syscall filter, no new privileges, `MemoryDenyWriteExecute`, private `/tmp` and `/dev`, … (`systemd-analyze security` score 1.4, "OK"). |

Symlinks inside the root that point to other places inside the root keep
working. Symlinks that point outside are invisible and unusable. WebDAV
clients cannot create symlinks.

### Brute force

* Passwords are stored only as **Argon2id** hashes. Unknown user names take as
  long to check as real ones (dummy hash), so accounts can't be found by timing.
* **Per-IP ban**: 5 failed logins in 15 min → banned for 1 h. Banned addresses are
  disconnected before the TLS handshake. IPv6 clients are tracked per /64.
* **Per-account lock** against distributed guessing: 20 failures from anywhere →
  no password checks for that account for 15 min. Clients that had already
  logged in from their address keep working.
* Every failure is answered only after a 1 s delay. Argon2 checks run on a
  bounded pool, so a flood of attempts can't exhaust CPU or RAM.
* All of these thresholds can be changed in `[brute_force]`.
* Failures are logged with client IP and user name (`journalctl -u safedav`), and
  the format works with fail2ban if you also want firewall-level bans.

### Injection and code execution

* Memory-safe Rust. The server never runs a shell or external program, and
  Landlock plus `NoExecPaths` make it impossible.
* Uploaded files can't be executed on the server: the share is `noexec`, files
  are created without exec bits (`UMask=0027`), and Landlock denies execution.
* Uploaded HTML/SVG can't run script in a browser: every response carries
  `Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
* XML bodies are capped (1 MiB) and the XML parser does not resolve external
  entities (XXE) or expand entity bombs (both tested).
* User-controlled strings (paths, user names) are escaped before they are logged
  (no log injection). Header values are validated.

### Denial of service

Limits on total connections and connections per IP, a TLS handshake timeout,
a header read timeout (slowloris), an idle timeout for stalled transfers, a
header count and size limit, an optional per-file upload limit, and finite
PROPFIND depth.

### Integrity

Uploads (PUT) go to a hidden temporary file and are renamed over the target
only after the whole body arrived and was `fsync`ed. An aborted or oversized
upload never leaves a half-written file and never damages the previous version.
`DELETE /` (which would empty the share) is refused.

### TLS

rustls only (no OpenSSL), TLS 1.2/1.3 with safe cipher suites, and post-quantum
hybrid key exchange (X25519MLKEM768). TLS is on by default. It can be switched
off explicitly with `enabled = false` in `[tls]` (see *Without TLS* below). A
config without a `[tls]` section is rejected, so plain HTTP is never the result
of an omission.

## Debian / Ubuntu packages

Ready-made packages for Debian 13 and Ubuntu 26.04 (amd64) are attached to each
[GitHub release](https://github.com/sorrelfox/safedav/releases), together with
a `SHA256SUMS` file. To build them yourself:

```sh
./packaging/build-debs.sh          # needs podman (or ENGINE=docker)
# → dist/safedav_0.8.5-1~deb13_amd64.deb        (Debian 13 "trixie")
# → dist/safedav_0.8.5-1~ubuntu26.04_amd64.deb  (Ubuntu 26.04)
```

Each package is built and tested inside a container of its distribution, so it
matches that distribution's glibc. Install the one for your system:

```sh
sudo apt install ./safedav_0.8.5-1~deb13_amd64.deb
```

The package installs `/usr/bin/safedav`, the systemd unit, and
`/etc/safedav/config.toml` (a conffile: your edits are kept on upgrades). It
creates the system user `safedav` and the share `/var/lib/safedav/files`.
It does **not** enable or start the service. Configure it first (steps 1-3
below), then `sudo systemctl enable --now safedav`. Upgrades restart the
service if it was running. `apt purge safedav` keeps your files and the user.

## Build from source

The Rust packaged by Debian 13 is too old (MSRV 1.88). Use rustup:

```sh
sudo apt install build-essential cmake curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
cargo build --release          # → target/release/safedav
cargo test                     # unit tests incl. symlink-escape and brute-force tests
```

Build on the target distribution (or one with the same or older glibc).

## Install without a package

```sh
sudo ./packaging/install.sh
```

This creates the system user `safedav`, `/usr/local/bin/safedav`,
`/etc/safedav/config.toml` (from `packaging/config.example.toml`),
`/etc/safedav/tls/`, the share `/var/lib/safedav/files` and
`/etc/systemd/system/safedav.service`.

## Configure

### 1. TLS certificate

Put `fullchain.pem` and `privkey.pem` into `/etc/safedav/tls/`. The unit
passes every file there to the service via `LoadCredential=`, so they can stay
readable by root only. They must be **copies, not symlinks**: systemd skips
symlinks in that directory.

**Let's Encrypt** (certbot): a deploy hook copies the files after every renewal
and restarts the service:

```sh
sudo tee /etc/letsencrypt/renewal-hooks/deploy/safedav.sh >/dev/null <<'EOF'
#!/bin/sh
set -e
live=/etc/letsencrypt/live/dav.example.com
install -m 0600 "$live/fullchain.pem" /etc/safedav/tls/fullchain.pem
install -m 0600 "$live/privkey.pem"   /etc/safedav/tls/privkey.pem
systemctl restart safedav
EOF
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/safedav.sh
sudo /etc/letsencrypt/renewal-hooks/deploy/safedav.sh   # first copy
```

**Self-signed** (testing, LAN):

```sh
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
  -keyout /etc/safedav/tls/privkey.pem -out /etc/safedav/tls/fullchain.pem \
  -subj /CN=dav.example.com -addext subjectAltName=DNS:dav.example.com
```

**Without TLS** (trusted local network): in `/etc/safedav/config.toml` set

```toml
[tls]
enabled = false
```

and leave `/etc/safedav/tls/` empty; `cert` and `key` are ignored. The URL is
then `http://…`. Passwords and files cross the network unencrypted, so anyone
on the same network can read them; the server logs a warning at startup.
Windows Explorer refuses Basic Auth over plain HTTP by default (see *Clients*).

### 2. Accounts

```sh
safedav hash-password            # asks twice, prints:  password_hash = "$argon2id$..."
sudoedit /etc/safedav/config.toml
```

```toml
[[user]]
name = "alice"
password_hash = "$argon2id$v=19$m=47104,t=1,p=1$..."
```

User names: 1–64 characters from `A-Z a-z 0-9 . _ - @`. Use long passwords;
the hasher warns below 12 characters. To script it: `echo 'pw' | safedav hash-password`.

### 3. Start

```sh
sudo -u safedav safedav check-config     # validates everything without starting
sudo systemctl enable --now safedav
journalctl -u safedav -f
```

After changing the config (accounts, limits), run `sudo systemctl restart safedav`.

### Other paths and ports

* **Different share directory** (e.g. `/srv/webdav`): change `server.root` in the
  config **and** add it to the unit with `sudo systemctl edit safedav`:
  ```ini
  [Service]
  ReadWritePaths=/srv/webdav
  NoExecPaths=/srv/webdav
  ```
  The directory must belong to `safedav`. Paths under `/home` also need `ProtectHome=no`.
* **Port 443**: `listen = ["0.0.0.0:443", "[::]:443"]`. The unit grants
  `CAP_NET_BIND_SERVICE` for this.
* Open the port in the firewall, e.g. `sudo ufw allow 8443/tcp`.

### Behind a reverse proxy (nginx, Caddy, …)

```toml
[server]
listen = ["127.0.0.1:8080"]
trusted_proxies = ["127.0.0.1"]

[tls]
enabled = false
```

The proxy must set
`X-Forwarded-For`, pass `Authorization`, `Destination`, `Depth`, `Overwrite`,
`If`, `Lock-Token` and `Timeout` through, and must not limit the body size below
your largest file. `Destination` URLs carry the public host name, but safedav
uses only their path, so that is fine.

## Clients

URL: `https://dav.example.com:8443/`

* **Windows Explorer**: "Map network drive" → `https://dav.example.com:8443/`.
  By default Windows allows Basic Auth over HTTPS only. For a server with TLS
  disabled, set `HKLM\SYSTEM\CurrentControlSet\Services\WebClient\Parameters\BasicAuthLevel`
  to `2` and restart the WebClient service. Its default file size limit is 50 MB, changeable via
  `HKLM\SYSTEM\CurrentControlSet\Services\WebClient\Parameters\FileSizeLimitInBytes`.
* **macOS Finder**: Go → Connect to Server → `https://dav.example.com:8443/`.
* **Linux**: GNOME Files / Dolphin `davs://dav.example.com:8443/`, `davfs2`, or `rclone`.
* Without TLS use `http://` (GNOME/Dolphin: `dav://`).
* **iOS/Android**: any WebDAV-capable file manager.

## Operation notes

* **Clients get 403 on upload / new folder / delete?** The server tests at
  startup whether the share is writable and logs an `ERROR` with the exact fix
  if not. Every refused operation is also logged with the operating-system
  reason (`journalctl -u safedav`). The usual causes are a share outside
  `/var/lib/safedav` that is missing from `ReadWritePaths=`, or files that
  don't belong to `safedav`. `sudo -u safedav safedav check-config` runs the
  same write test, but only the running service sees the systemd sandbox.

* Banned IPs are kept in memory only. A restart clears them, along with WebDAV
  locks and the login cache.
* `idle_timeout_secs` (default 300) closes connections on which nothing moves.
  Raise it if very slow clients, or server-side copies of huge trees, need longer.
* A power loss mid-upload can leave a hidden `.safedav-upload-*` file. Such
  files are never listed or reachable over WebDAV and can be deleted at any time.
* Log level: `SAFEDAV_LOG=debug` (e.g. via `systemctl edit safedav`, `Environment=`).

## Layout

```
src/main.rs       CLI (serve, check-config, hash-password), startup order, TLS
src/config.rs     config file parsing and strict validation
src/auth.rs       Basic Auth, Argon2id, brute-force protection, login cache
src/fs.rs         kernel-confined filesystem (cap-std), atomic uploads
src/server.rs     connection limits, timeouts, body limits, security headers
src/sandbox.rs    Landlock self-restriction
packaging/        systemd unit, example config, install script, .deb build (deb/)
```

## Security

Please report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md), not as public issues.

## License

[MIT](LICENSE)
