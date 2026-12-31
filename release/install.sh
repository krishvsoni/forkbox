#!/bin/sh
set -eu

home=/opt/forkbox
command=/usr/local/bin/forkbox
rule=/etc/sudoers.d/forkbox

fail() {
  echo "forkbox: $1" >&2
  exit 1
}

[ "$(id -u)" -eq 0 ] || fail "run this with sudo"

if [ "${1:-}" = "--remove" ]; then
  if pgrep -x forkbox-vmm >/dev/null; then
    fail "a sandbox is still running"
  fi
  rm -rf "$home"
  rm -f "$command" "$rule"
  echo "forkbox is removed"
  exit 0
fi

[ "$(uname -m)" = x86_64 ] || fail "only 64-bit Intel and AMD machines are supported"
[ -f /sys/fs/cgroup/cgroup.controllers ] || fail "cgroup v2 is off, use Ubuntu 22.04 or newer"
for tool in mke2fs mount sudo visudo; do
  command -v "$tool" >/dev/null || fail "$tool is missing"
done

owner=${SUDO_USER:-root}
case $owner in
  *[!a-zA-Z0-9._-]*) fail "unexpected user name" ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
install -d -m 0755 "$home" "$home/bin" "$home/assets"
install -d -m 0700 "$home/sandboxes"
install -m 0755 "$here/bin/forkbox" "$here/bin/forkbox-vmm" "$home/bin/"
install -m 0444 "$here/assets/vmlinux" "$here/assets/rootfs.squashfs" "$home/assets/"
install -m 0555 "$here/assets/user-kernel" "$here/assets/forkbox-guest" "$home/assets/"

rm -rf "$home/harness" "$home/examples"
cp -R "$here/harness" "$here/examples" "$home/"
sed -i "s|^root = .*|root = \"$home\"|" "$home/harness/policies/default.toml"
chown -R root:root "$home/harness" "$home/examples"
chmod -R u=rwX,go=rX "$home/harness" "$home/examples"
ln -sfn "$home/bin/forkbox" "$command"

if [ "$owner" != root ]; then
  draft=$(mktemp)
  echo "$owner ALL=(root) NOPASSWD: $home/bin/forkbox-vmm --root $home *" > "$draft"
  visudo -cqf "$draft" || fail "sudo refused the new rule"
  install -m 0440 "$draft" "$rule"
  rm -f "$draft"
fi

if [ ! -e /dev/kvm ]; then
  echo "note: /dev/kvm is missing. Turn on virtualization in the BIOS to use the strongest isolation."
fi
echo "forkbox is ready. See what works here with: forkbox tiers"
