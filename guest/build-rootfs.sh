#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
  echo "usage: build-rootfs.sh <alpine-minirootfs.tar.gz> <forkbox-guest> <assets-dir>" >&2
  exit 1
fi

base=$1
guest=$2
assets=$3

work=$(mktemp -d /dev/shm/forkbox-rootfs.XXXXXX)
trap 'rm -rf "$work"' EXIT

tar -xzf "$base" -C "$work"
cp /etc/resolv.conf "$work/etc/resolv.conf"
chroot "$work" /sbin/apk add --no-cache --quiet nodejs npm git \
  python3 py3-openpyxl poppler-utils sqlite file
chroot "$work" /sbin/apk del --quiet apk-tools
rm -rf "$work/etc/resolv.conf" "$work/var/cache/apk"

find "$work" -xdev -type f -perm /6000 -exec chmod a-s {} +
mkdir -p "$work/workspace" "$work/cgroup"
echo 'sandbox:x:10001:10001::/workspace/home:/sbin/nologin' >> "$work/etc/passwd"
echo 'sandbox:x:10001:' >> "$work/etc/group"
install -m 0755 "$guest" "$work/usr/local/bin/forkbox-guest"

mkdir -p "$assets"
rm -f "$assets/rootfs.squashfs"
mksquashfs "$work" "$assets/rootfs.squashfs" -quiet -no-progress -noappend -comp gzip
chmod 0444 "$assets/rootfs.squashfs"
