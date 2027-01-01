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
| `harness/policies` | Limits, command allowlist, allowed hosts, and the OPA policies: `isolation.rego` picks the sandbox, `patch.rego` blocks files in a patch |
| `harness/workflows` | The brief, and the fixed commands before and after the agent |
| `harness/skills` | [Skills](skills.md) |

Tools can use `http://` or `https://` for an allowed host. Node, Python, git, curl, pip and cargo are told to trust the proxy's certificate. A tool with its own trust store can read it from `/run/forkbox-ca.pem`.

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

## Publish a branch

forkbox can push an accepted patch to a new branch, ready for a pull request:

```sh
export FORKBOX_GIT_TOKEN=...
forkbox run --source ./repo --task "Fix the rounding bug in toCents" \
  --publish https://github.com/team/repo --branch fix/rounding
```

It happens only after the patch passed the gate and every check. The agent's sandbox is destroyed first. A second, clean sandbox fetches `--base` (`main` by default), applies the patch and pushes it. The token stays on your machine, and the proxy adds it as a request leaves. The proxy reads each push and lets it do one thing: create that one branch. It refuses changes to existing branches, deletions, tags and push options.

- Use a token limited to one repository, with read and write access to its contents and nothing else. Give it a short expiry. forkbox does not issue short-lived tokens yet.
- **A new branch can start your CI.** If your workflows run on every push and hold secrets, the unreviewed patch runs next to them. Limit those workflows to `main` or require approval.
- The patch must apply to the remote base branch. Files checked out with Windows line endings may not.
- A fetched copy of the repository can be up to 32 MB, and a push up to 1 MB.

`patch.rego` blocks patches to CI, build, dependency and hook files. It sees the tenant, the workflow, the trust level and the changed paths, so a team can relax or tighten it. If it gives no answer, the patch is rejected.

`isolation.rego` decides how strong the sandbox must be, from the tenant, the workflow and `--trust`. See [isolation tiers](isolation.md). The command line acts as the tenant `local`. A hosted service must call `forkbox_harness::execute` with the tenant and operator it authenticated. The command line takes the operator from your account name in the environment, so it is a label and not proof.

## Results

Each run writes `runs/<run_id>/`:

| File | What it is |
| --- | --- |
| `host.jsonl` | Host decisions, in order, each with the team, the person, the run and the sandbox. The evidence |
| `guest.untrusted.jsonl` | What the sandbox printed. A debugging aid |
| `publish.host.jsonl`, `publish.guest.untrusted.jsonl` | The same two logs for the publishing sandbox, if you used `--publish` |
| `patch.untrusted.diff`, `report.untrusted.md` or `table.untrusted.csv` | The result, present only if it passed the artifact gate |

Exit codes: `0` result accepted, checks passed and the branch pushed if you asked for one, `2` run finished but one of those did not happen, `1` the run failed.
