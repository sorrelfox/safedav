#!/bin/bash
# Runs inside the build container (see packaging/build-debs.sh).
#   $1  distribution tag used in the version, e.g. deb13, ubuntu26.04
#   $2  maintainer, "Name <email>"
# Source is mounted read-only at /src, output goes to /out, caches to /cache.
set -euo pipefail

dist=$1
maint=$2
src=/src
out=/out
export CARGO_HOME=/cache/cargo
export CARGO_TARGET_DIR=/cache/target-$dist

# /etc/os-release is provided by the build container.
# shellcheck source=/dev/null
. /etc/os-release
codename=${VERSION_CODENAME:-unstable}
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$src/Cargo.toml" | head -n1)
debver="${version}-1~${dist}"
arch=$(dpkg --print-architecture)

echo ">>> $PRETTY_NAME: building safedav $debver ($arch)"
cd "$src"
cargo build --release --locked
cargo test --release --locked

work=$(mktemp -d)
pkg="$work/safedav_${debver}_${arch}"
bin="$CARGO_TARGET_DIR/release/safedav"

install -D -m 0755 "$bin" "$pkg/usr/bin/safedav"
install -D -m 0644 packaging/safedav.service "$pkg/usr/lib/systemd/system/safedav.service"
install -D -m 0640 packaging/config.example.toml "$pkg/etc/safedav/config.toml"
install -d -m 0700 "$pkg/etc/safedav/tls"
install -D -m 0644 README.md "$pkg/usr/share/doc/safedav/README.md"

install -d -m 0755 "$pkg/usr/share/man/man1"
gzip -9n -c packaging/deb/safedav.1 > "$pkg/usr/share/man/man1/safedav.1.gz"
chmod 0644 "$pkg/usr/share/man/man1/safedav.1.gz"

doc="$pkg/usr/share/doc/safedav"
cat > "$doc/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: safedav

Files: *
Copyright: $(date +%Y) ${maint%% <*}
License: MIT

Files: usr/bin/safedav (statically linked Rust crates)
Copyright: the respective authors
License: MIT or Apache-2.0 or ISC or BSD-3-Clause
Comment: aws-lc, rustls, tokio, hyper, dav-server, cap-std, landlock and
 other crates are compiled into the binary under their own permissive licenses.

License: MIT
 Permission is hereby granted, free of charge, to any person obtaining a copy
 of this software and associated documentation files (the "Software"), to deal
 in the Software without restriction, including without limitation the rights
 to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 copies of the Software, and to permit persons to whom the Software is
 furnished to do so, subject to the following conditions:
 .
 The above copyright notice and this permission notice shall be included in
 all copies or substantial portions of the Software.
 .
 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 SOFTWARE.

License: Apache-2.0
 On Debian systems the full text is in /usr/share/common-licenses/Apache-2.0.
EOF

cat > "$work/changelog" <<EOF
safedav (${debver}) ${codename}; urgency=medium

  * safedav ${version} for ${PRETTY_NAME}.

 -- ${maint}  $(date -R)
EOF
gzip -9n -c "$work/changelog" > "$doc/changelog.Debian.gz"
chmod 0644 "$doc/changelog.Debian.gz" "$doc/copyright"

install -d -m 0755 "$pkg/usr/share/lintian/overrides"
cat > "$pkg/usr/share/lintian/overrides/safedav" <<'OVR'
# Holds password hashes: root:safedav 0640 (group set by dpkg-statoverride).
safedav: non-standard-file-perm 0640 != 0644 [etc/safedav/config.toml]
# Holds the TLS private key, read by systemd (LoadCredential=) as root only.
safedav: non-standard-dir-perm 0700 != 0755 [etc/safedav/tls/]
OVR

mkdir -p "$pkg/DEBIAN"
for s in postinst prerm postrm; do
    install -m 0755 "packaging/deb/$s" "$pkg/DEBIAN/$s"
done
echo /etc/safedav/config.toml > "$pkg/DEBIAN/conffiles"

# Shared library dependencies, as dpkg-shlibdeps computes them.
shl="$work/shlibs"
mkdir -p "$shl/debian"
printf 'Source: safedav\n\nPackage: safedav\nArchitecture: any\n' > "$shl/debian/control"
depends=$(cd "$shl" && dpkg-shlibdeps -O "$pkg/usr/bin/safedav" | sed -n 's/^shlibs:Depends=//p')

(cd "$pkg" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | sort -z | xargs -0 md5sum) > "$pkg/DEBIAN/md5sums"
chmod 0644 "$pkg/DEBIAN/md5sums" "$pkg/DEBIAN/conffiles"

cat > "$pkg/DEBIAN/control" <<EOF
Package: safedav
Version: ${debver}
Architecture: ${arch}
Maintainer: ${maint}
Installed-Size: $(du -sk --exclude=DEBIAN "$pkg" | cut -f1)
Depends: ${depends}, passwd
Recommends: systemd
Section: net
Priority: optional
Description: hardened WebDAV server confined to a single directory
 safedav serves one directory over WebDAV (HTTPS, Basic Auth). Every
 account has full access inside that directory and none outside it,
 enforced by the kernel (openat2 RESOLVE_BENEATH, Landlock) and by the
 systemd sandbox. Passwords are Argon2id hashes; failed logins lead to
 per-IP bans and per-account locks.
EOF

dpkg-deb --build --root-owner-group -Zxz "$pkg" "$out/" >/dev/null
deb="$out/safedav_${debver}_${arch}.deb"
echo ">>> built $deb"
dpkg-deb --info "$deb" | sed -n '/Package:/,/Description:/p'
echo ">>> lintian"
lintian --info --tag-display-limit 0 "$deb" || true
