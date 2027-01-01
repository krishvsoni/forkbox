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

for path in usr/sbin/crond usr/bin/crontab bin/su bin/login sbin/getty; do
  rm -f "$work/$path"
done
for name in sshd dropbear sudo doas su crond crontab login getty; do
  if [ -n "$(find "$work" -xdev -name "$name" ! -type d)" ]; then
    echo "the guest image must not contain $name" >&2
    exit 1
  fi
done
find "$work" -xdev -type f -perm /6000 -exec chmod a-s {} +
mkdir -p "$work/workspace" "$work/cgroup"
ln -sf /run/hosts "$work/etc/hosts"
ln -sf /run/machine-id "$work/etc/machine-id"
echo 'sandbox:x:10001:10001::/workspace/home:/sbin/nologin' >> "$work/etc/passwd"
echo 'sandbox:x:10001:' >> "$work/etc/group"
install -m 0755 "$guest" "$work/usr/local/bin/forkbox-guest"

mkdir -p "$assets"
rm -f "$assets/rootfs.squashfs"
mksquashfs "$work" "$assets/rootfs.squashfs" -quiet -no-progress -noappend -comp gzip
chmod 0444 "$assets/rootfs.squashfs"
