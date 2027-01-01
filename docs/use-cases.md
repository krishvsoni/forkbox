# Use cases

Each workflow fixes the brief, the programs, the network and the one kind of result that may leave. Pick one with `--workflow`.

| Workflow | Give it | You get | Network |
| --- | --- | --- | --- |
| `patch`, the default | A JavaScript repository | A patch | Package mirror, then none |
| `documents` | A folder of invoices, contracts or spreadsheets | A report | None |
| `message-triage` | A folder with a suspicious message or file | A report | None |
| `private-data` | A folder with sensitive records | A small table of group totals | None |

Every one has a sample and a recorded plan, so you can try it without an API key. Run these from the installed folder, `/opt/forkbox`, or from a checkout:

```sh
forkbox run --workflow documents --source examples/invoices --task demo --script examples/plans/documents.json --output ~/runs
forkbox run --workflow message-triage --source examples/message --task demo --script examples/plans/message-triage.json --output ~/runs
forkbox run --workflow private-data --source examples/patients --task demo --script examples/plans/private-data.json --output ~/runs
```

Leave out `--script` and say what you want in `--task` to let a model do the work on your own folder. Claude is the default, and [you can choose another](setup.md#choose-a-model).

## What the gate accepts

**A report** is plain Markdown. A live link, an image, HTML, a hidden character or a known secret rejects it, so opening it cannot load or run anything. It can still be wrong. A person decides.

**A table** must have exactly the columns the workflow lists. Text cells must come from a fixed list, numbers must be plain numbers, and every group must reach the smallest allowed size. Spreadsheet formulas do not pass.

## Limits to know

- **The model sees what the agent prints.** Command output goes to the model provider you chose. The `private-data` brief tells the agent not to print records, but nothing enforces that yet. Do not use it on real patient or customer records unless your agreement with the model provider covers them.
- The gate checks the shape of a table, not its truth. An agent that was misled could still write wrong totals.
- `message-triage` only looks. It never opens a file the way a victim would. It always demands the microVM, whatever `--trust` says.
- Scanned pages have no text, and there is no text recognition yet.

## Make your own

Copy a file in `harness/workflows` and change it. `private-data.toml` is written for the sample's columns, so start there for your own table:

```toml
[deliver]
kind = "table"
max_rows = 20
columns = [
    { type = "label", name = "branch", allowed = ["Delhi", "Pune", "Other"] },
    { type = "count", name = "accounts", smallest = 25 },
    { type = "number", name = "average_balance" },
]
```

Set `offline = true` unless the work needs downloads. Your folder is copied in, so the original is never changed.
