---
name: error-handling
description: Fix swallowed errors, crashes, leaked details, bad retries and missing timeouts. Use when a change adds or alters a failure path.
---
# Error handling

Goal: every failure is noticed once, by code that can act on it, and the system is left in a known state.

## Find the failure paths

List what can fail in the code you touch: input, network, disk, parsing, timeouts, cancellation. Then look at what happens to each failure today.

```any
["grep", "-rnE", "catch|\\.on\\('error'|reject\\(|process\\.exit|unhandledRejection", "src"]
```

Make the failure happen before you change anything. Passing bad input straight to the code is usually enough.

```any
["node", "-e", "import('./src/amount.js').then((module) => console.log(module.toCents(undefined)))"]
```

## Decide what kind of failure it is

| Kind | Example | Do |
| --- | --- | --- |
| Caller's mistake | Invalid input, missing record | Reject early with a specific error. Never retry |
| Temporary | Timeout, connection reset, 429, 503 | Retry with limits, then report |
| Bug | Broken invariant, `TypeError` | Let it fail loudly. Do not catch and carry on |
| Fatal at startup | Missing config | Stop with a clear message |

## Rules

- **Catch only what you can handle.** Otherwise let it pass. A catch that only logs and continues hides the failure.
- **Handle or rethrow, not both.** Logging at every level reports one failure many times. Log it once, where it is handled.
- **Keep the cause.** Use `new Error('cannot load invoice', { cause: error })`. Say what was attempted, and with which safe identifier.
- **Let callers tell errors apart by type or code,** never by message text.
- **Do not turn failure into a normal value.** An empty list for "the database is down" corrupts whatever reads it.
- **Await every promise.** A promise that is not awaited or returned loses its error. In `try`, write `return await`.
- **Clean up in `finally`.** Release files, locks and connections. Do not `return` or throw there, because it replaces the original error.
- **Leave no half-done work.** Use a transaction, or write to a temporary file and rename it.
- **Fail closed.** If a permission or signature check errors, the answer is no.

## Retries and timeouts

- Give every network call a timeout. Without one, a slow dependency becomes your outage.
- Retry only temporary failures, and only if repeating is safe. A payment needs an idempotency key first.
- Cap the attempts, grow the delay and add jitter. Honour `Retry-After`.
- Retry at one layer. Three layers with three attempts each make 27 calls.

## What people outside may see

Return a stable code, a plain message and a request id. Keep stack traces, SQL, file paths, tokens and personal data out of responses, and tokens and personal data out of logs too. Open `security-fix/error-handling` or `security-fix/logging` if the task is about leaked details.

## Test the failure

A failure path without a test is a guess. For each one you changed, assert:

1. the error type or code the caller gets, and that `cause` is kept
2. the state afterwards: nothing half written, resources released
3. for retries, the number of attempts, with an injected clock and no real sleeping

```any
["node", "--test", "test/amount.test.js"]
```

## Stay in scope

Follow the error style the repository already has. Do not add a new error hierarchy, logger or retry package for one fix. Report other swallowed errors you noticed in the summary and leave them alone.
