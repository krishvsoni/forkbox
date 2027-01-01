# Set up forkbox

## Use it

You need a 64-bit Intel or AMD machine with Ubuntu 22.04 or newer, or a similar Linux with cgroup v2. KVM is needed for the strongest tier. Turn on virtualization in the BIOS if `/dev/kvm` is missing.

Unpack a release and install it. Nothing has to be compiled:

```sh
tar xf forkbox-linux-x86_64.tar.gz
sudo ./forkbox/install.sh
forkbox tiers
```

It installs to `/opt/forkbox`, under 200 MB, and survives a reboot. Saved bases for fast starts add about 160 MB each, three at most. It lets your user start the sandbox helper without a password, and only that helper with that folder. `sudo ./forkbox/install.sh --remove` undoes everything.

If forkbox or the machine crashes, leftovers are removed by the guard process or by the next run. To do it right away, run `forkbox sweep`. It never touches a sandbox that is still in use.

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

A key in a variable lives as long as whoever issued it decided. Prefer a source that issues a new key for each run. forkbox asks for it when the first allowed request needs it, renews it before it expires, and revokes it when the network is sealed or the run ends.

**HashiCorp Vault or OpenBao**, for any engine that answers a read with a lease, such as `database/creds/<role>`:

```toml
[credentials.cred_pkg_ro]
source = "vault"
address = "https://vault.example.com:8200"
path = "artifactory/token/reader"
field = "access_token"
```

It reads the Vault token from `VAULT_TOKEN`, or from the variable named in `token_variable`. Add `ca_file` if your server uses a private certificate authority. A stored secret, such as one from `kv`, works too, but it has no lease, so it is only forgotten and not revoked.

**A GitHub App**, for `--publish`:

```toml
[credentials.cred_git_rw]
source = "github_app"
app_id = 123456
installation_id = 7890123
key_file = "/etc/forkbox/github-app.pem"
```

Each key covers the one repository you publish to, can only read and write its contents, and dies after an hour or at the end of the run. Give the App the `Contents: read and write` permission and install it only where you need it. For GitHub Enterprise Server, set `api` to its API address.

Keep the key file outside the folder you pass to `--source`. `host.jsonl` records each key by name when it is leased and released. `"revoked":false` means forkbox forgot the key but the key still works. `credential_not_revoked` means the service did not confirm, so revoke it by hand or wait for it to expire. If forkbox itself is killed, the key also lives until it expires.

## Choose a model

Claude drives the agent by default. Pick another provider, or another model, for one run:

```sh
export OPENAI_API_KEY=...
forkbox run --model openai --source ./repo --task "Fix the rounding bug in toCents"

export XAI_API_KEY=...
forkbox run --model xai:grok-4.7 --source ./repo --task "Fix the rounding bug in toCents"

forkbox run --model anthropic:claude-sonnet-5-6 --source ./repo --task "Fix the rounding bug in toCents"
```

Providers live in `harness/policies/default.toml`. `use` sets the default. Any service with a Responses API can be added, including a model on your own machine:

```toml
[model]
use = "local"

[model.providers.local]
api = "openai_responses"
url = "http://localhost:11434/v1"
model = "your-model"
```

`key` names the variable that holds the key. Leave it out if the service needs none. `effort` is `low`, `medium`, `high` or `xhigh`; leave it out for models that do not reason. Plain `http` works only for this machine.

The provider receives the task and everything the sandbox prints. Pick one you may share that data with.

## Publish a branch

forkbox can push an accepted patch to a new branch, ready for a pull request:

```sh
export FORKBOX_GIT_TOKEN=...
forkbox run --source ./repo --task "Fix the rounding bug in toCents" \
  --publish https://github.com/team/repo --branch fix/rounding
```

It happens only after the patch passed the gate and every check. The agent's sandbox is destroyed first. A second, clean sandbox fetches `--base` (`main` by default), applies the patch and pushes it. The key stays on your machine, and the proxy adds it as a request leaves. The proxy reads each push and lets it do one thing: create that one branch. It refuses changes to existing branches, deletions, tags and push options.

- Prefer a [GitHub App](#configure), which gives each run its own key. If you use `FORKBOX_GIT_TOKEN`, limit that token to one repository, with read and write access to its contents and nothing else, and give it a short expiry.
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

Add it all up, or look at one run step by step:

```sh
forkbox report --records runs
forkbox report --records runs --run run_0123456789abcdef
forkbox report --records runs --format prometheus
```

`--format json` gives the same numbers to a script. A denial means a rule held, not that someone attacked. [What the numbers mean](architecture.md#what-the-host-sees)

Exit codes: `0` result accepted, checks passed and the branch pushed if you asked for one, `2` run finished but one of those did not happen, `1` the run failed.
