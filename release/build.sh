#!/bin/sh
set -eu

if [ "$#" -ne 2 ] || [ "$(id -u)" -ne 0 ]; then
  echo "usage, as root: build.sh <cache-dir> <output-dir>" >&2
  exit 1
fi

project=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1" "$2"
cache=$(cd "$1" && pwd)
output=$(cd "$2" && pwd)

while read -r sum name url; do
  if ! echo "$sum  $cache/$name" | sha256sum -c --status 2>/dev/null; then
    curl --fail --silent --show-error --location --output "$cache/$name.part" "$url"
    echo "$sum  $cache/$name.part" | sha256sum -c --quiet
    mv "$cache/$name.part" "$cache/$name"
  fi
done < "$project/release/sources.txt"

sh "$project/release/build-programs.sh" "$cache/alpine.tar.gz" "$output/programs"
kernels=$output/kernels
if [ ! -f "$kernels/vmlinux" ]; then
  sh "$project/guest/build-kernel.sh" machine "$cache/alpine.tar.gz" "$cache/linux-6.18.71.tar.xz" "$kernels"
fi
if [ ! -f "$kernels/user-kernel" ]; then
  sh "$project/guest/build-kernel.sh" user "$cache/ubuntu.tar.gz" "$cache/linux-6.18.71.tar.xz" "$kernels"
fi
sh "$project/release/bundle.sh" "$cache/alpine.tar.gz" "$output"
