# Set up forkbox

## Use it

You need a 64-bit Intel or AMD machine with Ubuntu 22.04 or newer, or a similar Linux with cgroup v2. KVM is needed for the strongest tier. Turn on virtualization in the BIOS if `/dev/kvm` is missing.

Unpack a release and install it. Nothing has to be compiled:

```sh
tar xf forkbox-linux-x86_64.tar.gz
sudo ./forkbox/install.sh
forkbox tiers
```

It installs to `/opt/forkbox`, under 200 MB, and survives a reboot. It lets your user start the sandbox helper without a password, and only that helper with that folder. `sudo ./forkbox/install.sh --remove` undoes everything.

A sandbox gets 2 processors and 2 GB of memory, but never more than half the memory of the machine. Memory is only taken when used. Change the limits under `[resources]` in `/opt/forkbox/harness/policies/default.toml`.

The `own` tier also needs `node`, `npm` and `git` on the machine for the `patch` workflow, or `python3` and `poppler-utils` for the others.

There is no published release yet. Build one with the next section.

## Build a release

On Ubuntu with `squashfs-tools` and `curl`, 8 GB of memory and 6 GB of free disk. Every download is checked against `release/sources.txt`:

```sh
sudo sh release/build.sh cache out
```

A pushed `v*` tag builds and publishes the same file on GitHub.

## Develop

Work on Linux, or on Windows with an Ubuntu WSL2 distribution. The host program can be built anywhere. The two Linux programs need the musl target:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build -p forkbox-cli
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release -p forkbox-guest -p forkbox-vmm --target x86_64-unknown-linux-musl --target-dir target/guest
```

Then, as root on Linux or inside WSL, with the files named in `release/sources.txt`:

```sh
bin=target/guest/x86_64-unknown-linux-musl/release
sh guest/build-kernel.sh machine alpine.tar.gz linux-6.18.71.tar.xz target/assets
sh guest/build-kernel.sh user ubuntu.tar.gz linux-6.18.71.tar.xz target/assets
sh guest/build-rootfs.sh alpine.tar.gz $bin/forkbox-guest target/assets
sh guest/install.sh /run/forkbox target/assets $bin/forkbox-vmm $bin/forkbox-guest --memory
```

`--memory` keeps everything in RAM, so run `install.sh` again after a reboot or `wsl --shutdown`. The kernels are only rebuilt when their configuration or version changes.

Check your work:

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p forkbox-cli -- --ignored
```

The engine only builds on Linux, so run its own tests there with `cargo test -p forkbox-hypervisor -p forkbox-vmm`. The last command above runs the hostile example and the limit attacks on all four tiers, and every use case, and asserts that each attack is blocked.

On Windows, add `--test-threads=1` to the last command. WSL can hang for 30 seconds when several programs start in it at the same moment from a new terminal.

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

`isolation.rego` decides how strong the sandbox must be, from the tenant, the workflow and `--trust`. See [isolation tiers](isolation.md). The command line acts as the tenant `local`. A hosted service must call `forkbox_harness::execute` with the tenant it authenticated.

## Results

Each run writes `runs/<run_id>/`:

| File | What it is |
| --- | --- |
| `host.jsonl` | Host decisions, in order. The evidence |
| `guest.untrusted.jsonl` | What the sandbox printed. A debugging aid |
| `patch.untrusted.diff`, `report.untrusted.md` or `table.untrusted.csv` | The result, present only if it passed the artifact gate |

Exit codes: `0` result accepted and checks passed, `2` run finished but the result was rejected or a check failed, `1` the run failed.
