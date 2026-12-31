#!/bin/sh
set -eu

if [ "$#" -ne 4 ]; then
  echo "usage: build-kernel.sh <machine|user> <base.tar.gz> <linux.tar.xz> <assets-dir>" >&2
  echo "base is the Alpine minirootfs for machine and Ubuntu base for user" >&2
  exit 1
fi

if [ -z "${FORKBOX_PRIVATE_MOUNTS:-}" ]; then
  FORKBOX_PRIVATE_MOUNTS=1 exec unshare --mount sh "$0" "$@"
fi

kind=$1
base=$2
source=$3
assets=$4

case $kind in
  machine) config=kernel.config architecture=x86_64 image=vmlinux ;;
  user) config=user-kernel.config architecture=um image=linux ;;
  *) echo "unknown kernel kind: $kind" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'umount "$work" && rmdir "$work"' EXIT
mount -t tmpfs -o size=4g,mode=0755 forkbox-kernel "$work"

tar -xzf "$base" -C "$work"
cp /etc/resolv.conf "$work/etc/resolv.conf"
mknod -m 666 "$work/dev/null" c 1 3
case $kind in
  machine)
    chroot "$work" /sbin/apk add --no-cache --quiet build-base flex bison bc perl linux-headers elfutils-dev
    ;;
  user)
    export DEBIAN_FRONTEND=noninteractive
    chroot "$work" /usr/bin/apt-get -o APT::Sandbox::User=root -qq update
    chroot "$work" /usr/bin/apt-get -o APT::Sandbox::User=root -o Dpkg::Use-Pty=0 -qq install \
      --no-install-recommends gcc libc6-dev make flex bison bc perl >/dev/null
    ;;
esac

mkdir "$work/linux"
tar -xJf "$source" -C "$work/linux" --strip-components=1 \
  --exclude='*/Documentation' --exclude='*/drivers/gpu/drm/amd/include' --exclude='*/tools/testing'
mkdir -p "$work/linux/Documentation"
: > "$work/linux/Documentation/Kconfig"
cp "$(dirname "$0")/$config" "$work/linux/forkbox.config"

chroot "$work" /usr/bin/env KBUILD_BUILD_USER=forkbox KBUILD_BUILD_HOST=forkbox \
  KBUILD_BUILD_TIMESTAMP=2027-01-01 ARCH="$architecture" image="$image" /bin/sh -eu -c '
  cd /linux
  make -s KCONFIG_ALLCONFIG=forkbox.config allnoconfig
  if grep -vxF -f .config forkbox.config; then
    echo "the kernel dropped the options above" >&2
    exit 1
  fi
  make -s -j"$(nproc)" "$image"
  strip --strip-debug "$image"
'
mkdir -p "$assets"
case $kind in
  machine) install -m 0444 "$work/linux/vmlinux" "$assets/vmlinux" ;;
  user) install -m 0555 "$work/linux/linux" "$assets/user-kernel" ;;
esac
