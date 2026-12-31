#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: update-owasp.sh <checkout of OWASP/CheatSheetSeries>" >&2
  exit 1
fi

checkout=$1
target=$(dirname "$0")/../skills/security-fix/references/owasp
topics=$(dirname "$0")/owasp-topics.txt
commit=$(git -C "$checkout" rev-parse HEAD)

rm -rf "$target"
mkdir -p "$target"
for sheet in "$checkout"/cheatsheets/*_Cheat_Sheet.md; do
  topic=$(basename "$sheet" _Cheat_Sheet.md | tr 'A-Z_' 'a-z-')
  if grep -qx "$topic" "$topics"; then
    cp "$sheet" "$target/$topic.md"
  fi
done
while read -r topic; do
  if [ ! -f "$target/$topic.md" ]; then
    echo "missing upstream: $topic" >&2
    exit 1
  fi
done < "$topics"
cp "$checkout/LICENSE.md" "$target/LICENSE"
cat > "$target/NOTICE" <<NOTICE
OWASP Cheat Sheet Series, by the OWASP Foundation and its contributors
https://cheatsheetseries.owasp.org
Source: https://github.com/OWASP/CheatSheetSeries at commit $commit
Licence: Creative Commons Attribution-ShareAlike 4.0 International, see LICENSE

Changes: this is a selection of the series, and files were renamed.
The text is unmodified. OWASP does not endorse this project.
NOTICE
