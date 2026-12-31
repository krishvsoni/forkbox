# Skills

A skill is advice the agent loads when it reaches that step. It grants no permission.

| Skill | Use |
| --- | --- |
| `triage` | Reproduce a bug and prove its cause |
| `dependencies` | Install locked packages |
| `regression-test` | Add a test that fails without the fix |
| `repair` | Make the smallest change that works |
| `error-handling` | Fix or add a failure path |
| `security-fix` | Close a vulnerability, with matching OWASP cheat sheets attached |
| `verify` | Test offline and write an honest summary |
| `read-documents` | Extract and recheck the figures in business files |
| `inspect-message` | Examine a suspicious message without running it |
| `summarize-records` | Turn private records into safe group totals |

## Write one

Create `harness/skills/<name>/SKILL.md` with `name` and `description` in the front matter, then the instructions. Say in the description when to use it, because that line is all the agent sees until it loads the skill. List the skill under `skills` in a workflow and name it in that brief. An agent can only load the skills of its workflow.

Put commands in fenced blocks tagged `install`, `test` or `any` for the phase they run in, one JSON array per line. `cargo test -p forkbox-harness --test skills` runs each of them through the policy of the workflows that use it, so a skill cannot recommend something the gate denies.

## Attach references

Longer reading goes in `references/`. The agent sees the topic names when it loads the skill and opens one with `<skill>/<topic>`.

A selection of the [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org) is included: the sheets for flaws the agent can fix in JavaScript and Node source. `harness/scripts/owasp-topics.txt` lists them. Add a topic there when forkbox supports another language. They are under CC BY-SA 4.0, which also applies if you pass the sheets on. To update it, review a fresh checkout and run `sh harness/scripts/update-owasp.sh <checkout>`. The agent reads these files, so treat an update like a code change.
