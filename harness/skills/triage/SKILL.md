---
name: triage
description: Find and prove the root cause of a bug or failing test. Use before changing any code.
---
# Triage

Goal: one sentence that names the cause and explains every symptom, backed by a failing command.

## Map the repository

List tracked files, then read the manifest to learn how tests run.

```any
["git", "show", "--name-only", "--format=", "forkbox-base"]
["cat", "package.json"]
```

Search for the names in the task. Give folders, not the root, so `node_modules` stays out of the output.

```any
["grep", "-rn", "toCents", "src", "test"]
```

Read long files in ranges. The last three arguments are the file, the first line and the last line.

```any
["node", "-e", "const [file, from, to] = process.argv.slice(1); const lines = require('node:fs').readFileSync(file, 'utf8').split('\\n'); lines.slice(from - 1, to).forEach((line, index) => console.log(Number(from) + index, line));", "src/amount.js", "1", "120"]
```

## Reproduce

Run the narrowest test that shows the bug and keep its exact error. `node --test` works in both phases. Use it for projects on the built-in runner.

```any
["node", "--test", "test/amount.test.js"]
```

With no test for the bug, call the code directly. Use `import()` so that both module systems work.

```any
["node", "-e", "import('./src/amount.js').then((module) => console.log(module.toCents(19.99)))"]
```

If the error is a missing package, load the `dependencies` skill first.

## Find the cause

1. Start at the wrong value and walk back to the first place it becomes wrong. The line that throws is often not the line at fault.
2. Write down what you expect a probe to print before you run it. A surprise means your model of the code is wrong, so fix the model first.
3. Change one thing per probe.
4. Search for the same mistake elsewhere. Report other cases, and fix them only if the task covers them.

## Stop when

- You can predict which inputs fail and which pass, and a run agrees with you.
- Or you have tried three separate explanations and none holds. Finish with what you ruled out. Do not patch a guess.
