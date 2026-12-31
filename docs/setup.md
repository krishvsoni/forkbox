# Set up the microVM

You need Linux with KVM, or Windows with an Ubuntu WSL2 distribution. Check that `/dev/kvm` exists there. Install `squashfs-tools` and `e2fsprogs` in it.

## 1. Build

The host program can be built anywhere. The two Linux programs need the musl target:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release -p forkbox-cli
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release -p forkbox-guest -p forkbox-vmm --target x86_64-unknown-linux-musl --target-dir target/guest
```

## 2. Download

Get these two and check their published checksums:

| File | Tested with |
| --- | --- |
| [Alpine minirootfs](https://alpinelinux.org/downloads/), x86_64 | 3.25.1 |
| [Linux source](https://kernel.org) | 6.18.71 |

## 3. Install

Run as root, on Linux or inside WSL:

```sh
bin=target/guest/x86_64-unknown-linux-musl/release
sh guest/microvm/build-kernel.sh <alpine-minirootfs.tar.gz> <linux.tar.xz> target/assets
sh guest/microvm/build-rootfs.sh <alpine-minirootfs.tar.gz> $bin/forkbox-guest target/assets
sh guest/microvm/install.sh /run/forkbox target/assets $bin/forkbox-vmm --memory
```

The kernel build needs about 4 GB of free memory and is only repeated when `kernel.config` or the kernel version changes.

`--memory` keeps everything in RAM, so run `install.sh` again after a reboot or `wsl --shutdown`. For a server, install to a disk path without `--memory`, and set `root` under `[isolation.microvm]` in `harness/policies/default.toml`.

`forkbox-vmm` starts as root, through `sudo -n` on Linux and `wsl.exe -u root` on Windows. The part that runs the machine drops to an unprivileged user before the guest starts.

## 4. Check

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p forkbox-cli --test sandbox -- --ignored
```

The engine only builds on Linux, so run its own tests there with `cargo test -p forkbox-hypervisor`. The last command above starts a real microVM, runs the hostile example and asserts that each attack is blocked.

## Configure

| Folder | Holds |
| --- | --- |
| `harness/policies` | Limits, command allowlist, allowed hosts, protected files, and the OPA policy for isolation |
| `harness/workflows` | The brief, and the fixed commands before and after the agent |
| `harness/skills` | [Skills](skills.md) |

To give a host a key, name it in the route and map it to a variable on your machine:

```toml
[credentials]
cred_pkg_ro = "FORKBOX_PKG_TOKEN"

[[egress.routes]]
host = "packages.example.com"
methods = ["GET"]
path_prefix = "/npm"
credential = "cred_pkg_ro"
```

`isolation.rego` decides how strong the sandbox must be. It gets the tenant, the workflow and what the driver offers. The shipped policy always demands a microVM. The command line acts as the tenant `local`. A hosted service must call `forkbox_harness::execute` with the tenant it authenticated.

## Results

Each run writes `runs/<run_id>/`:

| File | What it is |
| --- | --- |
| `host.jsonl` | Host decisions, in order. The evidence |
| `guest.untrusted.jsonl` | What the sandbox printed. A debugging aid |
| `patch.untrusted.diff` | The patch, present only if it passed the artifact gate |

Exit codes: `0` patch accepted and checks passed, `2` run finished but the patch was rejected or a check failed, `1` the run failed.
