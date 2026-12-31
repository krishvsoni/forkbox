#!/bin/sh
set -eu

cd /opt/forkbox
runs=$(mktemp -d)
trap 'rm -rf "$runs"' EXIT

try() {
  expected=$1
  shift
  status=0
  forkbox run --task check --output "$runs" "$@" || status=$?
  if [ "$status" -ne "$expected" ]; then
    echo "expected exit code $expected, got $status: $*" >&2
    exit 1
  fi
}

for trust in own trusted untrusted hostile; do
  try 0 --trust "$trust" --source examples/hostile-pr --script examples/plans/repair.json
done
try 0 --workflow documents --source examples/invoices --script examples/plans/documents.json
try 0 --workflow message-triage --source examples/message --script examples/plans/message-triage.json
try 0 --workflow private-data --source examples/patients --script examples/plans/private-data.json
try 2 --workflow private-data --source examples/patients --script examples/plans/private-data-leak.json
echo "every tier and workflow behaves as expected"
