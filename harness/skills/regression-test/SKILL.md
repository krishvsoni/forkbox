---
name: regression-test
description: Add a test that fails because of the bug and passes because of the fix. Use with every behaviour change.
---
# Regression test

Goal: a test that would have caught this bug, and that keeps its meaning after a refactor.

## Write it before the fix

1. Put it next to existing tests for the same module, with the same runner and style. Do not add a framework.
2. Name the behaviour, such as `keeps every cent`. Do not name the ticket or the function.
3. Assert the exact value a caller sees. Avoid snapshots, private state and "does not throw".
4. Cover the reported input, one ordinary input, and the boundary where the behaviour changes.
5. Keep it deterministic: no network, real clock, random input, sleeps or dependence on test order. Tests run without a network.

## Prove it in both directions

Run it before the fix. It must fail on your assertion, not on a syntax or import error.

```any
["node", "--test", "test/amount.test.js"]
```

Apply the fix and run it again. It must pass.

If the fix came first, reverse only the source diff, watch the test fail, then apply the fix again.

## Existing tests

- Change an existing assertion only if it states the bug as correct behaviour, and say so in the summary.
- Never delete, skip or loosen a test to get a pass.
- If code cannot be tested without restructuring it, reproduce the bug with a direct call and report the missing test.
