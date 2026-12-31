#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: bundle.sh <alpine-minirootfs.tar.gz> <output-dir>" >&2
  exit 1
fi

project=$(cd "$(dirname "$0")/.." && pwd)
base=$1
output=$2

work=$(mktemp -d /var/tmp/forkbox-bundle.XXXXXX)
trap 'rm -rf "$work"' EXIT
bundle=$work/forkbox
mkdir -p "$bundle/bin" "$bundle/assets"

install -m 0755 "$output/programs/forkbox" "$output/programs/forkbox-vmm" "$bundle/bin/"
install -m 0555 "$output/programs/forkbox-guest" "$output/kernels/user-kernel" "$bundle/assets/"
install -m 0444 "$output/kernels/vmlinux" "$bundle/assets/"
sh "$project/guest/build-rootfs.sh" "$base" "$bundle/assets/forkbox-guest" "$bundle/assets"
cp -R "$project/harness" "$project/examples" "$project/LICENSE.md" "$bundle/"
install -m 0755 "$project/release/install.sh" "$bundle/install.sh"

name=forkbox-linux-x86_64.tar.gz
tar -czf "$output/$name" -C "$work" --owner=0 --group=0 forkbox
(cd "$output" && sha256sum "$name" > "$name.sha256")
