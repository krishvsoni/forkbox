<div align="center">

# forkbox

**A safe place for AI agents to touch things you don't trust.**

Code, documents and private data today. Browsers and databases next.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)
[![Built with Rust](https://img.shields.io/badge/built%20with-Rust-b7410e.svg)](Cargo.toml)
[![Status: early](https://img.shields.io/badge/status-early-orange.svg)](#roadmap)

[Quick start](#quick-start) · [Use cases](#use-cases) · [Roadmap](#roadmap) · [Architecture](docs/architecture.md) · [Setup](docs/setup.md)

</div>

---

forkbox gives every agent run its own throwaway virtual machine. The agent works freely inside. Your files, keys and network stay outside. One checked result comes back.

```console
$ forkbox run --source ./suspicious-pr --task "Fix the rounding bug in toCents"

verify    npm test passed
result    patch.untrusted.diff (untrusted, review before using)
files     src/amount.js
agent     "toCents rounded down; it now rounds to the nearest cent"
```

## Features

- **A real wall.** Every run gets its own virtual machine and Linux kernel, deleted afterwards.
- **The right wall.** Four strengths, from a filtered process to a full VM. You say how far you trust the code. [Compare](docs/isolation.md)
- **Keys stay out.** forkbox adds them on your side, as a request leaves.
- **No open network.** Only the hosts you allow, and tests run offline.
- **Rules, not promises.** Fixed policy checks every command. The model cannot change it.
- **One checked result.** A patch, a report or a table, in a strict format that cannot act when you open it.
- **Any model.** Claude by default, or any service with a Responses API.
- **A log you can trust.** Every decision is recorded outside the sandbox, and `forkbox report` adds it up.

## Quick start

You need Linux with KVM, or Windows with WSL2. [Set it up once](docs/setup.md), then watch a malicious install script and an invoice with hidden instructions fail. No API key needed:

```sh
forkbox run --source examples/hostile-pr --task demo --script examples/plans/repair.json
forkbox run --source examples/invoices --workflow documents --task demo --script examples/plans/documents.json
```

Run it on your own repository, with Claude, GPT, Grok or [a local model](docs/setup.md#choose-a-model):

```sh
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
forkbox run --source ./repo --task "Fix the rounding bug in toCents"

export OPENAI_API_KEY=...
forkbox run --model openai --source ./repo --task "Fix the rounding bug in toCents"
```

## How it works

![forkbox architecture](docs/architecture.svg)

The agent proposes, fixed rules decide, and a separate machine does the work. [Read more](docs/architecture.md)

## Use cases

| | What the agent does | Status |
| --- | --- | --- |
| **Code** | Builds, tests and fixes pull requests from strangers | Works today |
| **Web browsing** | Visits unknown pages, and rolls back when one turns bad | Planned |
| **Finance and legal files** | Reads invoices and contracts that may hide instructions | Works today |
| **Security triage** | Inspects suspicious messages and attachments without running them | Works today |
| **Private data** | Analyses sensitive records and returns only group totals | Early, [read the limits](docs/use-cases.md#limits-to-know) |
| **What-if tests** | Tries several pricing rules or migrations from one starting point | Planned |
| **Support and refunds** | Looks up orders freely, but needs approval to change one | Planned |

[Try each one](docs/use-cases.md)

## Roadmap

- [x] Own virtual machine engine
- [x] Isolation tiers: process, container, user-space kernel and virtual machine
- [x] Command policy, network allowlist and result checks
- [x] JavaScript projects, documents, message triage and private data
- [x] One-command install on Linux
- [x] Fast, clean start from a saved base, and cleanup after crashes
- [x] Choice of model, and a report on denials, limits and cleanup
- [ ] `fork()`: try many ideas from one starting point, keep the best
- [ ] `rollback()`: return to the last good state
- [ ] Tool permissions that change with each step, with human approval
- [ ] Browsers and databases
- [ ] macOS
- [ ] More languages

## License

[MIT](LICENSE.md), © 2027 [Krish Soni](https://krishsoni.co). The bundled OWASP cheat sheets keep their own license, [CC BY-SA 4.0](harness/skills/security-fix/references/owasp/NOTICE).
