---
name: summarize-records
description: Turn sensitive records into group totals that identify nobody. Use before writing a table from private data.
---
# Summarize records

Goal: the table answers the question and nobody can be found in it.

## Learn the shape, not the people

Print column names, row counts and missing values. Do not print rows.

```test
["python3", "-c", "import csv, sys; rows = list(csv.DictReader(open(sys.argv[1], newline=''))); print(len(rows), list(rows[0])); print({name: sum(not row[name] for row in rows) for name in rows[0]})", "patients.csv"]
```

## Count the groups first

```test
["python3", "-c", "import csv, collections, sys; print(collections.Counter(row[sys.argv[2]] for row in csv.DictReader(open(sys.argv[1], newline=''))))", "patients.csv", "region"]
```

Merge every group below the limit before you compute anything else. If exactly one group had to be left out, a reader who knows the grand total can work it out by subtraction, so merge it with the next smallest instead.

## Compute and write

Drop rows with missing values and count them. Round averages to one decimal, so that one person cannot move the last digit in a telling way.

## Check before you finish

Read your own table back. It must have only the agreed columns, no group under the limit, and no value that belongs to one person.

```test
["cat", "/workspace/out/table.csv"]
```

In the finish summary give the number of records used and left out. Give no examples from the data.
