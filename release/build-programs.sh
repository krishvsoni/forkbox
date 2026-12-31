#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: build-programs.sh <alpine-minirootfs.tar.gz> <output-dir>" >&2
  exit 1
fi

if [ -z "${FORKBOX_PRIVATE_MOUNTS:-}" ]; then
  FORKBOX_PRIVATE_MOUNTS=1 exec unshare --mount sh "$0" "$@"
fi

project=$(cd "$(dirname "$0")/.." && pwd)
base=$1
output=$2

work=$(mktemp -d /var/tmp/forkbox-programs.XXXXXX)
trap 'umount "$work/dev/null" "$work/proc" 2>/dev/null; rm -rf --one-file-system "$work"' EXIT

tar -xzf "$base" -C "$work"
cp /etc/resolv.conf "$work/etc/resolv.conf"
: > "$work/dev/null"
mount --bind /dev/null "$work/dev/null"
mount -t proc proc "$work/proc"
chroot "$work" /sbin/apk add --no-cache --quiet cargo rust build-base cmake perl linux-headers

mkdir "$work/project"
cp -R "$project/crates" "$project/Cargo.toml" "$project/Cargo.lock" "$work/project/"
chroot "$work" /usr/bin/env HOME=/root RUSTFLAGS='-C target-feature=+crt-static' /bin/sh -eu -c '
  cd /project
  cargo build --locked --quiet --release -p forkbox-cli -p forkbox-vmm -p forkbox-guest --target x86_64-alpine-linux-musl
'
mkdir -p "$output"
for program in forkbox forkbox-vmm forkbox-guest; do
  install -m 0755 "$work/project/target/x86_64-alpine-linux-musl/release/$program" "$output/"
done
