#!/bin/bash
# Starts a built program and checks that its page opens, and only with the key.
set -euo pipefail
log=$(mktemp)
"$1" -no-browser > "$log" &
trap 'kill $!' EXIT
for _ in $(seq 20); do
  grep -q '#' "$log" && break
  sleep 0.5
done
address=$(grep -oE 'http://127[^#]+' "$log")
key=$(grep -oE '#[A-Z0-9]+' "$log" | tr -d '#')
curl -fsS "$address" | grep -q '<title>Homecheck</title>'
curl -fsS -H "X-Key: $key" "${address}state" | grep -q '"Phase"'
test "$(curl -s -o /dev/null -w '%{http_code}' "${address}state")" = 403
echo "$1 works"
