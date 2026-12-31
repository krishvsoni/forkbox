#!/bin/sh
set -eu

if [ "$#" -lt 3 ]; then
  echo "usage: install.sh <root> <assets-dir> <forkbox-vmm> [--memory]" >&2
  exit 1
fi

root=$1
assets=$2
vmm=$3

mkdir -p "$root"
if [ "${4:-}" = "--memory" ] && ! mountpoint -q "$root"; then
  mount -t tmpfs -o size=2g,mode=0755,nosuid forkbox "$root"
fi

install -d -m 0755 "$root/bin" "$root/assets"
install -d -m 0700 "$root/sandboxes"
install -m 0444 "$assets/vmlinux" "$assets/rootfs.squashfs" "$root/assets/"
install -m 0755 "$vmm" "$root/bin/forkbox-vmm"
