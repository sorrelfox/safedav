#!/bin/bash
# Build .deb packages for Debian 13 and Ubuntu 26.04 in containers.
#   ./packaging/build-debs.sh            # both
#   ./packaging/build-debs.sh deb13      # only one
# Output: dist/safedav_<version>-1~<dist>_amd64.deb
# Env: ENGINE=podman|docker, MAINTAINER="Name <email>" (default: git config)
set -euo pipefail
cd "$(dirname "$0")/.."

ENGINE=${ENGINE:-podman}
MAINTAINER=${MAINTAINER:-"$(git config user.name) <$(git config user.email)>"}
if ! [[ "$MAINTAINER" =~ ^[^\<]*[^[:space:]\<][^\<]*\ \<[^\>]+@[^\>]+\>$ ]]; then
    echo "error: maintainer '$MAINTAINER' is not 'Name <email>'; set MAINTAINER or git config user.name/user.email" >&2
    exit 1
fi

declare -A BASES=(
    [deb13]=docker.io/library/debian:trixie
    [ubuntu26.04]=docker.io/library/ubuntu:26.04
)
targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(deb13 ubuntu26.04)

if [ "$ENGINE" = podman ]; then
    userflag=(--userns=keep-id)
else
    userflag=(--user "$(id -u):$(id -g)")
fi

mkdir -p dist target/deb-cache
for t in "${targets[@]}"; do
    base=${BASES[$t]:?unknown target $t (use: ${!BASES[*]})}
    "$ENGINE" build -t "safedav-build:$t" --build-arg "BASE=$base" \
        -f packaging/deb/Containerfile packaging/deb
    "$ENGINE" run --rm "${userflag[@]}" --security-opt label=disable \
        -v "$PWD:/src:ro" -v "$PWD/target/deb-cache:/cache" -v "$PWD/dist:/out" \
        "safedav-build:$t" bash /src/packaging/deb/build-in-container.sh "$t" "$MAINTAINER"
done
ls -l dist/
