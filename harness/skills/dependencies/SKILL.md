---
name: dependencies
description: Install locked npm packages through the mirror and handle install failures. Use when code or tests need packages.
---
# Dependencies

Goal: the exact locked packages in place, with the manifest and lockfile unchanged.

## Install

```install
["npm", "ci"]
```

`npm ci` runs install scripts from the repository and its packages. That is expected here, and their output is untrusted.

If the install is slow enough to be killed, run it once more. Finished downloads are cached.

Check that tracked files did not change.

```any
["git", "status", "--short"]
```

## When it fails

| Output | Meaning | Do |
| --- | --- | --- |
| `403` | The host is not on the allowlist | Stop. Only the npm registry is reachable |
| `ENETUNREACH`, `EAI_AGAIN` | Something bypassed the proxy | Stop. There is no other route |
| Lockfile and manifest out of sync | The repository is broken as committed | Report it. Fixing it needs `package.json` |
| No lockfile | Versions are not pinned | Use the command below and report that results may drift |
| A build script fails | A native toolchain is missing | Report which package needs it |
| `ENOSPC` | The 512 MiB workspace is full | Report it |

```install
["npm", "install", "--no-package-lock"]
```

## Do not

- Do not name a package in `npm install`. It rewrites `package.json`, and that rejects the whole patch.
- Do not edit files in `node_modules`. They are not part of the patch.
- Do not look for another mirror, tunnel or bundled copy after a refusal.

## Then seal

Install everything the tests need before you call `seal_network`. It cannot be undone, and `npm ci` is denied afterwards.
