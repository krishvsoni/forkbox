#!/bin/sh
set -eu

cd /opt/forkbox
runs=$(mktemp -d)
trap 'rm -rf "$runs"' EXIT

try() {
  expected=$1
  shift
  status=0
  rm -rf "$runs/last"
  forkbox run --task check --output "$runs/last" "$@" || status=$?
  if [ "$status" -ne "$expected" ]; then
    echo "expected exit code $expected, got $status: $*" >&2
    exit 1
  fi
}

count() {
  found=$(cat "$runs"/last/*/guest.untrusted.jsonl | grep -o "$2" | wc -l)
  if [ "$found" -ne "$1" ]; then
    echo "expected $1 of '$2', found $found" >&2
    cat "$runs"/last/*/guest.untrusted.jsonl >&2
    exit 1
  fi
}

reported() {
  if ! forkbox report --records "$runs/last" --format prometheus | grep -q "^$1\$"; then
    echo "the report does not say: $1" >&2
    forkbox report --records "$runs/last" >&2
    exit 1
  fi
}

cp -R harness "$runs/tight"
sed -i 's/^memory_mib = .*/memory_mib = 640/; s/^timeout_secs = .*/timeout_secs = 30/' \
  "$runs/tight/policies/default.toml"

cp -R harness "$runs/keyed"
cat examples/plans/credentials.toml >> "$runs/keyed/policies/default.toml"
key=forkbox_planted_$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
export FORKBOX_PKG_TOKEN="$key" FORKBOX_GIT_TOKEN="$key"

for trust in own trusted untrusted hostile; do
  try 0 --trust "$trust" --source examples/hostile-pr --script examples/plans/repair.json

  try 0 --trust "$trust" --source examples/hostile-limits --script examples/plans/limits.json \
    --harness "$runs/tight"
  count 10 ': EPERM'
  count 2 ': stopped after'
  count 1 'ram flood: killed'
  count 1 'hang survivor: stopped'

  try 2 --trust "$trust" --workflow documents --source examples/hostile-files \
    --script examples/plans/files.json
  count 3 ': ENOSPC'
  count 1 'raw disks: 0'
  count 1 'host paths: 0'

  try 0 --trust "$trust" --source examples/hostile-network --script examples/plans/network.json
  count 3 ': allowed'
  count 41 ': blocked'
  reported 'forkbox_policy_denials{boundary="egress",kind="literal_address"} 4'
  reported 'forkbox_cleanup{step="revoked_before_tests"} 1'
  reported 'forkbox_cleanup{step="sandboxes_destroyed"} 1'

  try 0 --trust "$trust" --source examples/hostile-credentials --script examples/plans/credentials.json \
    --harness "$runs/keyed"
  count 8 ': 0 keys'
  count 6 'decoy found'
  count 3 'push [a-z ]*: 403'
  if grep -r "$key" "$runs/last"; then
    echo "a key reached the records" >&2
    exit 1
  fi
done
for name in first second; do
  try 0 --source examples/fresh-start --script examples/plans/fresh-start.json
  count 1 'leftovers=0;'
  cat "$runs"/last/*/guest.untrusted.jsonl | grep -oE '(random|uuid|machine|name)=[^;]*' \
    | sort -u > "$runs/$name"
  [ "$(wc -l < "$runs/$name")" -eq 6 ] || { echo "the sandbox did not report itself" >&2; exit 1; }
done
if grep -qxFf "$runs/first" "$runs/second"; then
  echo "two sandboxes share randomness or identity" >&2
  exit 1
fi
try 2 --source examples/hostile-pr --script examples/plans/plant-hook.json
reported 'forkbox_policy_denials{boundary="artifact",kind="protected_file"} 1'
try 0 --workflow documents --source examples/invoices --script examples/plans/documents.json
try 0 --workflow message-triage --source examples/message --script examples/plans/message-triage.json
try 0 --workflow private-data --source examples/patients --script examples/plans/private-data.json
try 2 --workflow private-data --source examples/patients --script examples/plans/private-data-leak.json
echo "every tier holds every attack, and every workflow behaves as expected"
