---
name: repair
description: Make a minimal source change with git apply and recover when a diff does not apply. Use once the cause is known.
---
# Repair

Goal: the smallest change that removes the cause and that a reviewer can check in one read.

## Write the diff

1. Read the exact lines you will change right before writing the diff. Context lines must match byte for byte, including tabs.
2. Prefix paths with `a/` and `b/`, and give three lines of context.
3. Count the lines in each hunk header: context plus removed lines on the left, context plus added lines on the right.
4. End the diff with a newline.
5. For a new file, use `--- /dev/null` and a header of `@@ -0,0 +1,N @@`.

Pass the diff through `stdin`. Check it first, then apply it.

```any
["git", "apply", "--check", "-"]
["git", "apply", "-"]
```

## When it does not apply

- `patch does not apply`: the context is stale. Read the file again and rebuild the diff from what you see.
- `corrupt patch`: a hunk count is wrong or the last newline is missing.
- After two failures on one hunk, send a smaller hunk.

To undo a change, send the same diff again in reverse.

```any
["git", "apply", "--reverse", "-"]
```

## Keep it reviewable

- Fix the cause where it happens. Do not catch, default or retry around it.
- Follow the naming, error style and module system of the file you are in.
- Leave formatting, renames, comments and nearby cleanups alone.
- Keep public names and signatures. If the fix must change one, say so in the summary.
- Do not add a dependency. It needs `package.json`, which is protected.

These reject the whole patch: protected files, renames, symlinks, binary files, file mode changes, more than 50 files, or text shaped like a real secret. If the right fix needs one of them, stop and explain it in the summary. Do not hide it in another file.
