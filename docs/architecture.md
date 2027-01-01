# Architecture

Two inputs are assumed hostile: the code in the sandbox, and the text the model reads. So neither the guest nor the model decides anything. Both only propose.

![forkbox architecture](architecture.svg)

## One run

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent loop
    participant G as Policy gate
    participant V as microVM
    participant E as Egress broker
    participant X as Artifact gate

    Note over A,V: isolation.rego must accept the sandbox first
    G->>V: restore a clean VM, renew it and copy the source in
    rect rgb(239, 245, 253)
        Note over A,E: Install phase
        A->>G: propose a command
        G->>V: run it, if the rules allow
        V->>E: web request
        E-->>V: response, if host, method and path are allowed
        V-->>A: output, marked untrusted
    end
    rect rgb(253, 246, 234)
        Note over A,E: Test phase, offline for good
        A->>G: seal the network
        G-xE: channel closed
        G->>V: edit and test
        V-->>A: output, marked untrusted
    end
    G->>V: run the final checks and write the patch
    rect rgb(239, 248, 241)
        Note over V,X: Teardown
        G-xV: stop the VM and revoke its token
        V->>X: one file, read through a second, clean VM
        G-xV: end the VM, delete the disk, confirm, then free its share
        Note over X: check the patch,<br/>deliver it as untrusted
    end
```

## The code

```mermaid
flowchart LR
    cli --> harness
    harness --> policy
    harness --> control
    harness --> egress
    harness --> artifact
    harness --> sandbox
    cli --> report
    control --> policy
    sandbox -. starts .-> vmm
    vmm --> hypervisor
    hypervisor -. boots .-> guest
    control <-. vsock .-> guest
    egress <-. vsock .-> guest
```

Solid arrows are Rust dependencies. Dotted arrows cross a process or machine boundary. `core` and `protocol` hold the shared types.

The sandbox is a microVM unless the operator trusts the code more. See [isolation tiers](isolation.md).

| Box | Crate | Rule it enforces |
| --- | --- | --- |
| Agent loop | `harness` | Model output is a `Proposal`, never an action |
| Policy gate | `policy` | Only the gate can construct `Approved<T>` |
| Control daemon | `control` | Accepts only `Approved<T>`, then checks arguments, size, session and deadline again |
| microVM | `sandbox`, `vmm`, `hypervisor`, `guest` | `isolation.rego` sets the tier a run needs, and Rust refuses a weaker one before launch |
| Commands channel | `protocol::control` | `run_cmd`, `status`, `stop` and nothing else |
| Web requests channel | `protocol::egress` | The guest has no network interface except loopback |
| Egress broker | `egress` | Host, method and path allowlist; public addresses only; every redirect re-checked; each request number works once |
| Vault | `egress::vault`, `egress::leases` | A key is leased on the host for one run, from HashiCorp Vault, OpenBao, a GitHub App or a variable. It is added on the outbound leg and handed back when the network is sealed |
| Artifact gate | `artifact` | One strict format per workflow: patch, report or table. `patch.rego` blocks CI, build and hook files, then a secret scan; output stays untrusted |
| Host log | `core::telemetry` | Separate file from guest output; the run stops if it cannot be written |
| Report | `report` | Reads only the host logs and never repeats text that came from a sandbox |

## Decisions

**The two exits are streams, not a network.** The microVM has no network device. The host opens both channels, and a small forwarder in the guest turns proxy requests into frames on the egress stream. There is no route to remove and no firewall rule to get wrong. Identity comes from which stream a request arrived on. Sealing the network drops the stream. The frames run over vsock.

**HTTPS is opened outside the sandbox.** Inside, every allowed host name points at the sandbox itself, where a small forwarder passes the encrypted bytes to the host. The host ends the TLS connection, reads the request and applies the same rules as for plain HTTP. It then makes its own HTTPS connection to the real server. Each run gets a new certificate authority that covers only the allowed hosts. Its private key never enters the sandbox. There is no `CONNECT` and no passthrough: bytes that the proxy cannot open are dropped and recorded.

**Rego decides the tier, Rust enforces it.** The policy is evaluated in process, without network or clock builtins. It sees the tenant, the workflow and how far the operator trusts the code. Hostile is the default and demands a microVM. Rust then picks the lightest usable tier that is strong enough, and [never a weaker one](isolation.md). An error, a conflict, a missing answer or an unknown tier refuses the run. Rego cannot switch off the other controls.

**DNS is filtered in the resolver the connection uses.** A name that resolves to any non-public address fails, and the socket can only use addresses that passed. There is no second lookup to rebind.

**Export happens after the guest is dead.** The workspace is a size and inode capped disk. A second, fresh microVM attaches it read-only and opens one path with `openat2` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`. The host kernel never mounts guest data.

**The engine is our own and does one job.** `hypervisor` boots a Linux kernel on KVM with two disks, a random number source and a vsock channel. It has no network card, PCI, ACPI, USB, graphics or device hotplug, so there is no code for hostile guests to attack there. The guest kernel is built from source with the matching minimal configuration. All raw memory access sits in `memory.rs`, where every guest address is bounds-checked. A request that breaks the device protocol stops the machine.

**The host opens every channel.** A guest that tries to open one gets a reset. A guest that ignores flow control is cut off.

**The machine gives up its rights before the guest runs.** It opens KVM, the kernel, the disks and the channel. Then it enters an empty root directory and its own namespaces, takes a user id of its own, and accepts a syscall allowlist whose only `ioctl` is "run this CPU". Any other call kills it.

**The privileged part is one small program.** `forkbox-vmm` creates the disk, starts the machine and bridges vsock to pipes. It takes a sandbox id and numbers, never a path or text from the guest. If its owner disappears, its input closes and the VM is killed. What a crash leaves is removed by the guard process described below.

**Limits hold twice.** A host cgroup caps CPU, memory and processes of every sandbox. Inside the VM, a cgroup caps memory and processes for everything that is not init, so hostile code cannot starve init.

**The import carries its length.** The guest can tell a complete archive from one that was cut short.

**A crash leaves nothing behind.** When the host sends crashes to a handler program, the usual core limit of zero is ignored. Every sandbox process sets the one value that stops it, so sandbox memory never reaches a host program.

**The guest agent is not dumpable.** It shares a UID with the code it runs, so without this a hostile process could write forged frames to its file descriptors.

**The diff parser accepts a grammar instead of searching for bad lines.** Hunks are consumed by their line counts, so content cannot pose as a header. Anything unknown rejects the patch.

**A failed control exchange ends the session.** After a timeout or a malformed reply the stream position is unknown, so the daemon refuses further calls and the run is torn down.

**Every microVM starts from the same clean base, once.** The first run boots a template VM, starts each runtime once to warm the cache, and freezes it before any disk, source, name or key is attached. Later runs map that memory copy-on-write, so nothing a tenant does can reach the base. The base is rebuilt when the engine, kernel, system disk, VM size or host boot changes. If it cannot be built, the run boots normally and the record says why. A used VM is never put back.

**A restored VM proves it is renewed before it can be used.** Copies of one memory image would otherwise produce the same keys and nonces. The engine sends a fresh seed and the time. The guest also reads its hardware random source, past anything that was buffered in the image, then forces the kernel to reseed. Only after that does it mount the new disk, take a new name and machine id, and open the source, network and command channels. A VM that skips this has no open channel, so the run stops.

**Teardown has seven steps and one order.** Stop, revoke, export, terminate, wipe, confirm, release. The helper reports each step as it finishes, and the host accepts them only in that order. A run whose cleanup cannot be confirmed is an error even if its patch was fine.

**A share is freed last.** A ledger on the host holds the CPUs, memory and slot of every sandbox. A new one is refused when its share does not fit. A cleanup that hangs keeps its share, so the machine is never promised twice.

**A crash is cleaned up from outside.** A separate guard process holds each share. When the command that owns it disappears, the guard removes the sandbox and then frees the share. If the guard dies too, its lock falls, and the next run or `forkbox sweep` does the same work. The proxy and its tokens live in the command itself, so they end with it. Leased keys that could not be revoked expire on their own.

## What the host sees

Every denial is recorded where it happens, outside the sandbox, with the team, person, run, sandbox and turn. What the sandbox prints goes to a separate file. It helps with debugging and is never evidence.

| Metric | What counts | Who saw it |
| --- | --- | --- |
| Guest and commands | Commands outside the rules, bad control messages, blocked system calls, process limit, out of memory, open file limit | Host for the first two. The limits depend on the tier, see below |
| Network and tokens | Denied hosts, `CONNECT`, literal and private addresses, redirects, Git scope, connections the proxy cannot open, replayed or revoked tokens | Host |
| Results | Unsafe paths and links, CI, build and hook files, oversized results, secrets, and secrets scrubbed from output | Host |
| Cleanup | Tokens revoked before the tests, keys revoked, disks wiped, sandboxes destroyed, abandoned sandboxes caught by the guard | Host |

`forkbox report` adds these up. It keeps requests that merely failed apart from requests that were denied.

**A denial is not an attack.** It means a rule held. Ordinary tools trip rules too: `npm` asks for system calls it can live without. The report lists a run as worth a look only when at least two separate host checks denied something in it.

**Limits have two witnesses.** Inside a VM, only the guest can see its own system calls and limits, so a captured guest could lie about them. The report shows those numbers on their own line and never counts them as a host check. A process or container shares the host kernel, so there the host counts for itself.

**Refused calls are counted by a watcher.** The filter hands each refused call to a small thread, which answers "not permitted" and adds one. Linux allows one such watcher per process tree. WSL already uses it, so for the process and container tiers on WSL the calls are still refused but not counted, and the report says so instead of showing zero.

**The guard keeps its own log.** It notes every sandbox it had to remove and every removal that got stuck. The report reads the totals from the machine itself, next to what the runs recorded.

## Any model can drive

The model only proposes, so it is replaceable. A provider is an entry in `default.toml`: an API style, an address, a variable with the key, and a default model. Two styles exist: Anthropic Messages, and the Responses API that OpenAI, xAI and several local servers speak. Every model gets the same four tools, and the same policy gate judges what it asks for.

The model key stays in the forkbox process and never enters a sandbox. Requests do not follow redirects, so a provider cannot pass the key on. An address must use HTTPS unless it is on this machine. An answer that was cut off, refused or failed is never acted on.

## Three trade-offs

| You choose | Towards safety | Towards comfort | How |
| --- | --- | --- | --- |
| Isolation or density | MicroVM | Container or process: lighter, shares your kernel | `--trust` and `isolation.rego` |
| Offline or reach | No network from the start | An install phase with a few allowed hosts, then offline tests | `offline` in the workflow, `[[egress.routes]]` |
| Inspected or simple traffic | HTTPS opened at the proxy | Passing encrypted bytes through is simpler, and blind | Fixed: forkbox always inspects. Tools that pin a certificate do not work |

## Known limits

- The microVM has been tested on WSL2 only, where KVM is nested.
- The engine is new and has had no outside security review. A flaw in it or in KVM would weaken the wall, which is why the network, key and patch checks sit outside the VM.
- The engine runs on x86-64 only.
- Only the microVM is restored from a base. The other tiers start fresh each time.
- Restored VMs share one kernel memory layout until the base is rebuilt. Random numbers, names and ids are not shared.
- The ledger covers one machine and one install folder. The short-lived template and helper VMs are not counted as their own share.
- A process and a container share the host kernel. They are only offered for code the operator vouches for.
- The user-space kernel tier is slow and new. Its kernel is the real Linux, so a bug there gives control of an unprivileged, filtered process, not of the host.
- The open file limit is sampled every 20 ms, because Linux keeps no count of it. A shorter burst is stopped but may not be counted.
- The report reads the log files again each time. It is a local summary, not a monitoring service.
- Command output reaches the model. The artifact gate guards what lands on disk, not what the model reads.
- The secret scan looks for the exact keys of this run, known shapes, and random values assigned to names like `token` or `password`. Encoding or splitting a secret defeats it. Keeping secrets out of the sandbox is the real control.
- An upstream that repeats a key in its answer is cut off, unless it encodes the key first.
- `patch.rego` covers known CI, build and hook files. A patch can still change code that CI runs, which is why it is delivered as untrusted.
- An allowed host is a way out for data. A request to the package registry can carry a secret in its path. Seal the network early, and allow as few hosts as you can.
- Tools that pin a certificate or bring their own trust store refuse the proxy's certificate.
- Bodies are buffered: 1 MiB per request, 32 MiB per response.

## What comes next

The design has eight parts. The overview above is the first, and it is complete. The others deepen one box each.

| Part | Already here | Still to build |
| --- | --- | --- |
| 2 Isolation tiers | Trust levels, tier selection, all four tiers | A macOS driver |
| 3 Hardening | System call allowlist, non-root, no capabilities, no-new-privileges, memory, pid, fd and time limits | - |
| 4 Export | All five steps, helper machine, patch policy in Rego | - |
| 5 Egress | All five proxy steps, HTTPS opened at the proxy, offline test phase | Streaming bodies, HTTP/2 towards the guest |
| 6 Credentials | Five checks, read-only routes, branch-aware Git push for `cred_git_rw`, keys leased per run and revoked | Other vaults, such as the cloud providers' own |
| 7 Lifecycle | Clean restore, renewal, seven teardown steps, quota ledger, crash cleanup | - |
| 8 Observability | Typed denials at four host boundaries, four metrics, cleanup health, a run timeline, text, JSON and Prometheus output | A live dashboard |

The agent can never push. Only the separate publishing sandbox can, and only to one new branch.
