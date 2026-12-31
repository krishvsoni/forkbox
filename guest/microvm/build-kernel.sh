#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
  echo "usage: build-kernel.sh <alpine-minirootfs.tar.gz> <linux.tar.xz> <assets-dir>" >&2
  exit 1
fi

if [ -z "${FORKBOX_PRIVATE_MOUNTS:-}" ]; then
  FORKBOX_PRIVATE_MOUNTS=1 exec unshare --mount sh "$0" "$@"
fi

base=$1
source=$2
assets=$3
config=$(dirname "$0")/kernel.config

work=$(mktemp -d)
trap 'umount "$work" && rmdir "$work"' EXIT
mount -t tmpfs -o size=4g,mode=0755 forkbox-kernel "$work"

tar -xzf "$base" -C "$work"
cp /etc/resolv.conf "$work/etc/resolv.conf"
mknod -m 666 "$work/dev/null" c 1 3
chroot "$work" /sbin/apk add --no-cache --quiet build-base flex bison bc perl linux-headers elfutils-dev

mkdir "$work/linux"
tar -xJf "$source" -C "$work/linux" --strip-components=1 \
  --exclude='*/Documentation' --exclude='*/drivers/gpu/drm/amd/include' --exclude='*/tools/testing'
mkdir -p "$work/linux/Documentation"
: > "$work/linux/Documentation/Kconfig"
cp "$config" "$work/linux/forkbox.config"

chroot "$work" /bin/sh -eu -c '
  cd /linux
  make -s KCONFIG_ALLCONFIG=forkbox.config allnoconfig
  if grep -vxF -f .config forkbox.config; then
    echo "the kernel dropped the options above" >&2
    exit 1
  fi
  make -s -j"$(nproc)" vmlinux
  strip --strip-debug vmlinux
'
mkdir -p "$assets"
install -m 0444 "$work/linux/vmlinux" "$assets/vmlinux"
