#!/bin/sh
# Run once per day from a Linux scheduler under the dedicated collector account.
set -eu
umask 077
if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
  echo "Usage: export-daily-report.sh <feed URL> <absolute collector database> <absolute token file> [YYYY-MM-DD]" >&2
  exit 1
fi
case "$2" in
  /*) ;;
  *) echo "Use an absolute collector database path." >&2; exit 1 ;;
esac
day=${4-$(date -u --date=yesterday +%F)}
case "$day" in
  [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
  *) echo "Use a UTC date in YYYY-MM-DD format." >&2; exit 1 ;;
esac

base=$(dirname -- "$0")
out="$2.$day.json"
tmp=$(mktemp -- "$2.report.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
node "$base/../src/human-vault/event-collector-cli.ts" "$1" "$2" "$3" --report-day "$day" >"$tmp"

# Publish the complete file once. A matching retry is a no-op.
if ! ln -T -- "$tmp" "$out" 2>/dev/null; then
  if [ -L "$out" ] || [ ! -f "$out" ] || [ "$(stat -c %a -- "$out")" != 600 ] || ! cmp -s -- "$tmp" "$out"; then
    echo "Could not publish the report. Check permissions and reconcile any existing file." >&2
    exit 1
  fi
fi
