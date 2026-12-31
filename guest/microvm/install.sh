#!/bin/sh
set -eu

if [ "$#" -lt 4 ]; then
  echo "usage: install.sh <root> <assets-dir> <firecracker-dir> <forkbox-vmm> [--memory]" >&2
  exit 1
fi

root=$1
assets=$2
firecracker=$3
vmm=$4

mkdir -p "$root"
if [ "${5:-}" = "--memory" ] && ! mountpoint -q "$root"; then
  mount -t tmpfs -o size=2g,mode=0755,nosuid forkbox "$root"
fi

install -d -m 0755 "$root/bin" "$root/assets"
install -d -m 0700 "$root/sandboxes"
install -m 0444 "$assets/vmlinux" "$assets/rootfs.squashfs" "$root/assets/"
install -m 0755 "$vmm" "$root/bin/forkbox-vmm"
install -m 0755 "$firecracker"/firecracker-v*-x86_64 "$root/bin/firecracker"
install -m 0755 "$firecracker"/jailer-v*-x86_64 "$root/bin/jailer"
