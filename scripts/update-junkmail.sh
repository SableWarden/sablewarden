#!/bin/sh
# Brings the newest list of disposable email domains. Run the tests afterwards: they fail
# if an ordinary mail provider got onto the list.
set -eu
cd "$(dirname "$0")/.."
new=$(mktemp)
trap 'rm -f "$new"' EXIT
curl -fsS --proto '=https' --max-filesize 5000000 -o "$new" \
  https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf
if grep -qvE '^[a-z0-9.-]+$' "$new" || [ "$(wc -l < "$new")" -lt 10000 ]; then
  echo "the new list looks wrong, nothing was changed" >&2
  exit 1
fi
cp "$new" internal/junkmail/domains.txt
go test ./internal/junkmail
