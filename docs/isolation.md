# Isolation tiers

The question behind every tier: which kernel does the untrusted code share with you?

You say how far you trust the code. The policy turns that into the weakest tier it will accept. forkbox then uses the lightest tier on your machine that is at least that strong. It never goes below it. If nothing qualifies, the run is refused.

```sh
forkbox run --trust trusted --source ./my-repo --task "Fix the rounding bug"
forkbox tiers
```

| You say | Meaning | Policy asks for | You get |
| --- | --- | --- | --- |
| `hostile`, the default | Code that may try to break out | MicroVM | MicroVM |
| `untrusted` | Code from outside that you do not expect to attack you | User-space kernel | User-space kernel |
| `trusted` | Code you vouch for | Container | Container |
| `own` | Your own code, run with the programs on this machine | Process | Process |

If a tier does not work on your machine, you get the next stronger one that does. `forkbox tiers` shows which ones work.

## Compared

| | Process | Container | User-space kernel | MicroVM |
| --- | --- | --- | --- | --- |
| **Kernel boundary** | None, the host kernel and programs are shared | None, the host kernel is shared with a limited view | A user-space kernel in between | Its own kernel behind KVM |
| **Can be attacked** | The system calls the filter allows, and any installed file users can read | The system calls the filter allows | That kernel and its few host calls | The VM engine, its virtual devices and the command channel |
| **Cost** | Lightest | Light | Light start, slower system calls | Restores a saved kernel, reserves memory |
| **Fits** | Your own code | Code you trust | Untrusted code | Hostile code |
| **Needs** | node, git and other tools installed on the machine | Loop devices | Nothing special, no KVM | KVM |

## The container

Built in, with no Docker or other runtime. It starts a process with:

- its own mounts, process list, network, host name and cgroup, and no network interface except loopback
- a read-only system disk, a size-capped workspace and no folder from the host
- its own unprivileged user, no root inside and no capabilities at all
- an allowlist of system calls, which leaves out namespaces, mounts, BPF, io_uring, keyrings and tracing
- hard limits on CPU, memory, processes, files and disk

The result disk is never mounted by your kernel. After the sandbox stops, a throwaway helper machine reads it: a microVM, or the user-space kernel where KVM is missing. The process tier does the same. If neither works, these tiers are not offered.

The command policy, egress broker, vault and patch gate are the same for every tier and sit outside the wall.

A container still shares your kernel. One kernel bug that the filter does not hide is enough to escape. That is why it is only used for code you vouch for, and why the policy allows it only to the local operator, never to another tenant.

## The process

The same walls as the container, with one difference: there is no separate system disk. The code uses the programs installed on this machine, read-only. That is handy when you need your own toolchain, and weaker, because the code can read any program or library that ordinary users can read. Your home folder, `/etc` settings beyond a short list, and everything else stay out of view.

Only `--trust own` selects it, and only for the local operator.

## The user-space kernel

Linux itself, built from source to run as an ordinary program. System calls from the code stop at that kernel, which has no privileges on your machine. It needs no KVM, so it works on servers that do not offer virtualization.

- Our kernel and the channel run as two separate processes, each in its own empty root, as the same unprivileged user.
- The kernel process may make only the listed host calls. Anything else kills it. It has no network and sees only the two disks, the channel, `/dev/null`, `/dev/random` and a copy of the processor description.
- It uses the tracing mode of User-Mode Linux. The faster seccomp mode is switched off, because its own authors call it unsafe for untrusted code.

The price is speed. In a quick test, starting programs took about 3 to 16 times as long as on the host, and the sample repair took about 20 seconds instead of 3. It also uses one processor only. Prefer the microVM where KVM exists.

## Who enforces what

The same attacks run against every tier in `limits.rs`, `files.rs`, `egress.rs` and `credentials.rs` under `crates/cli/tests`. In `neighbours.rs`, one sandbox runs the limit attacks while others keep repairing code beside it.

| Attack | Stopped by | Where |
| --- | --- | --- |
| Tracing, mounts, namespaces, BPF, io_uring, kexec, raw and host-channel sockets | One allowlist of system calls, `crates/confine`. Anything not listed fails | Inside |
| Gaining privileges | Unprivileged user, empty capability sets, `no_new_privs`, no setuid files in the guest image | Inside |
| Fork bomb | `pids.max` | Inside and on the host |
| Memory flood | `memory.max`, and no swap | Inside and on the host |
| Processor hogging | `cpu.max` | Host |
| Open file flood | `RLIMIT_NOFILE` | Inside |
| A command that hangs | A deadline per command. The guest kills the command and everything it started, even detached. If the guest does not answer, the host ends the run | Inside and on the host |
| Disk or file flood | A fixed-size disk with about 10,000 files, and a capped `/tmp` that cannot run programs | Inside |
| Links, pipes, devices and oversized results | Read after the stop, in a helper machine, with `openat2` confined to the workspace | Helper machine and host |
| Zip-slip in the imported archive | The importer accepts only plain files and folders with plain relative paths | Inside |
| Private networks, cloud metadata and direct DNS | No network interface except loopback, so there is no route. The proxy also refuses literal addresses and names that resolve to a private one | Inside and on the host |
| `CONNECT`, tunnels and hidden destinations in HTTPS | The proxy opens every connection and checks the real host, method and path. Anything it cannot read is dropped | Host |
| DNS rebinding and redirects | The connection uses only the addresses that passed, and every redirect is checked again without the key | Host |
| Looking for keys in the environment, on disk or in memory | No key enters the sandbox. The program that starts it does not inherit your variables either | Host |
| Forged identity or `Authorization` headers | Dropped. The proxy knows the run from the channel it opened | Host |
| A replayed or expired proxy token | One increasing number per request, an expiry, and revocation at the seal | Host |
| Forged or malformed calls | Three methods, a strict schema, a size limit and a session check | Both ends |

On the process tier, programs on your machine may still be setuid. `no_new_privs` makes that bit useless.

## Remaining risk

No tier is perfect. A microVM still leaves the VM engine, its virtual devices and processor side channels. This is why the network, files, commands and keys are guarded outside the sandbox.

## Add a tier

Implement `IsolationDriver` in `crates/sandbox`: `tier` names its strength, `probe` says if it works here, `launch` returns a `Sandbox`. Add it to the list in `crates/cli/src/main.rs`. The policy, agent loop and exits do not change.

The rules are in `harness/policies/isolation.rego`. They see the tenant, the workflow and the trust level.
