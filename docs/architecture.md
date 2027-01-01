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
    G->>V: boot a fresh VM and copy the source in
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
        G-xV: delete the disk and confirm it is gone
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
| Vault | `egress::vault` | Secrets are read on the host and added on the outbound leg |
| Artifact gate | `artifact` | One strict format per workflow: patch, report or table. `patch.rego` blocks CI, build and hook files, then a secret scan; output stays untrusted |
| Host log | `core::telemetry` | Separate file from guest output; the run stops if it cannot be written |

## Decisions

**The two exits are streams, not a network.** The microVM has no network device. The host opens both channels, and a small forwarder in the guest turns proxy requests into frames on the egress stream. There is no route to remove and no firewall rule to get wrong. Identity comes from which stream a request arrived on. Sealing the network drops the stream. The frames run over vsock.

**The proxy speaks plain HTTP to the guest and HTTPS upstream.** It avoids a private CA in the guest. The cost is that tools must accept an `http://` registry address.

**Rego decides the tier, Rust enforces it.** The policy is evaluated in process, without network or clock builtins. It sees the tenant, the workflow and how far the operator trusts the code. Hostile is the default and demands a microVM. Rust then picks the lightest usable tier that is strong enough, and [never a weaker one](isolation.md). An error, a conflict, a missing answer or an unknown tier refuses the run. Rego cannot switch off the other controls.

**DNS is filtered in the resolver the connection uses.** A name that resolves to any non-public address fails, and the socket can only use addresses that passed. There is no second lookup to rebind.

**Export happens after the guest is dead.** The workspace is a size and inode capped disk. A second, fresh microVM attaches it read-only and opens one path with `openat2` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`. The host kernel never mounts guest data.

**The engine is our own and does one job.** `hypervisor` boots a Linux kernel on KVM with two disks, a random number source and a vsock channel. It has no network card, PCI, ACPI, USB, graphics or device hotplug, so there is no code for hostile guests to attack there. The guest kernel is built from source with the matching minimal configuration. All raw memory access sits in `memory.rs`, where every guest address is bounds-checked. A request that breaks the device protocol stops the machine.

**The host opens every channel.** A guest that tries to open one gets a reset. A guest that ignores flow control is cut off.

**The machine gives up its rights before the guest runs.** It opens KVM, the kernel, the disks and the channel. Then it enters an empty root directory and its own namespaces, takes a user id of its own, and accepts a syscall allowlist whose only `ioctl` is "run this CPU". Any other call kills it.

**The privileged part is one small program.** `forkbox-vmm` creates the disk, starts the machine and bridges vsock to pipes. It takes a sandbox id and numbers, never a path or text from the guest. If its owner disappears, its input closes and the VM is killed. Disks left by a crash are removed by a later launch, once they are older than twice the lifetime.

**Limits hold twice.** A host cgroup caps CPU, memory and processes of every sandbox. Inside the VM, a cgroup caps memory and processes for everything that is not init, so hostile code cannot starve init.

**The import carries its length.** The guest can tell a complete archive from one that was cut short.

**A crash leaves nothing behind.** When the host sends crashes to a handler program, the usual core limit of zero is ignored. Every sandbox process sets the one value that stops it, so sandbox memory never reaches a host program.

**The guest agent is not dumpable.** It shares a UID with the code it runs, so without this a hostile process could write forged frames to its file descriptors.

**The diff parser accepts a grammar instead of searching for bad lines.** Hunks are consumed by their line counts, so content cannot pose as a header. Anything unknown rejects the patch.

**A failed control exchange ends the session.** After a timeout or a malformed reply the stream position is unknown, so the daemon refuses further calls and the run is torn down.

**Teardown order is fixed.** Stop, revoke, export, destroy, confirm. A run whose cleanup cannot be confirmed is an error even if its patch was fine.

## Known limits

- The microVM has been tested on WSL2 only, where KVM is nested.
- The guest syscall filter is a list of forbidden calls, not the allowlist of part 3.
- The engine is new and has had no outside security review. A flaw in it or in KVM would weaken the wall, which is why the network, key and patch checks sit outside the VM.
- The engine runs on x86-64 only.
- A process and a container share the host kernel. They are only offered for code the operator vouches for.
- The user-space kernel tier is slow and new. Its kernel is the real Linux, so a bug there gives control of an unprivileged, filtered process, not of the host.
- Command output reaches the model. The artifact gate guards what lands on disk, not what the model reads.
- The secret scan matches known shapes. Encoding a secret defeats it. Keeping secrets out of the sandbox is the real control.
- `patch.rego` covers known CI, build and hook files. A patch can still change code that CI runs, which is why it is delivered as untrusted.
- Bodies are buffered: 1 MiB per request, 32 MiB per response.

## What comes next

The design has eight parts. The overview above is the first, and it is complete. The others deepen one box each.

| Part | Already here | Still to build |
| --- | --- | --- |
| 2 Isolation tiers | Trust levels, tier selection, all four tiers | A macOS driver |
| 3 Hardening | Non-root, no capabilities, no-new-privileges, memory, pid, fd and time limits | Allowlist seccomp profile, denial signals from the guest |
| 4 Export | All five steps | Archive extraction inside the guest, wider scan |
| 5 Egress | All five proxy steps, offline test phase | Streaming bodies, TLS termination for tools that need it |
| 6 Credentials | Five checks, read-only routes | Branch-aware Git push for `cred_git_rw`, short-lived leases from a real vault |
| 7 Lifecycle | Ordered teardown, confirmation | Snapshot restore, RNG re-seed, quota ledger, fork |
| 8 Observability | Four denial types with run and turn | Metrics, teardown health |

Git push stays off until part 6. A write credential without branch checks would let the guest push to `main`.
