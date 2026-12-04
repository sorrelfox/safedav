#!/bin/sh
# Install safedav on Debian 13 / Ubuntu 26.04.
# Usage (from the project directory, after `cargo build --release`):
#   sudo ./packaging/install.sh [path/to/safedav-binary]
set -eu

BIN=${1:-target/release/safedav}
HERE=$(dirname "$0")
ROOT_DIR=/var/lib/safedav/files

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root (sudo $0)" >&2
    exit 1
fi
if [ ! -x "$BIN" ]; then
    echo "error: $BIN not found; run 'cargo build --release' first" >&2
    exit 1
fi

install -m 0755 -o root -g root "$BIN" /usr/local/bin/safedav

if ! getent group safedav >/dev/null; then
    groupadd --system safedav
fi
if ! getent passwd safedav >/dev/null; then
    useradd --system --gid safedav --home-dir /nonexistent --no-create-home \
        --shell /usr/sbin/nologin --comment "safedav WebDAV server" safedav
fi

install -d -m 0750 -o root -g safedav /etc/safedav
install -d -m 0700 -o root -g root /etc/safedav/tls
if [ ! -e /etc/safedav/config.toml ]; then
    install -m 0640 -o root -g safedav "$HERE/config.example.toml" /etc/safedav/config.toml
    echo "created /etc/safedav/config.toml (edit it before starting)"
else
    echo "kept existing /etc/safedav/config.toml"
fi

if [ ! -d "$ROOT_DIR" ]; then
    install -d -m 0750 -o safedav -g safedav /var/lib/safedav "$ROOT_DIR"
    echo "created $ROOT_DIR"
fi

# The unit is written for the .deb layout (/usr/bin, /usr/share/doc).
sed -e 's|/usr/bin/safedav|/usr/local/bin/safedav|' \
    -e 's|/usr/share/doc/safedav|/usr/local/share/doc/safedav|' \
    "$HERE/safedav.service" > /etc/systemd/system/safedav.service
chmod 0644 /etc/systemd/system/safedav.service
install -d -m 0755 /usr/local/share/doc/safedav
install -m 0644 "$HERE/../README.md" /usr/local/share/doc/safedav/README.md
systemctl daemon-reload

cat <<EOF

Installed. Next steps:
  1. Copy the TLS certificate chain and key into /etc/safedav/tls/
     (fullchain.pem, privkey.pem) - see README.md for Let's Encrypt -
     or set enabled = false in [tls] to serve plain HTTP.
  2. Create a password hash:      safedav hash-password
     and add it to /etc/safedav/config.toml
  3. Check the configuration:     sudo -u safedav safedav check-config
  4. Start the service:           systemctl enable --now safedav
  5. Watch the log:               journalctl -u safedav -f
EOF
