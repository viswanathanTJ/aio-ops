#!/usr/bin/env bash
# Usage: check-dco.sh <rev-range>   e.g. origin/main..HEAD
# Every commit in the range must carry a Signed-off-by trailer whose email
# matches the commit author's email.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <rev-range>" >&2
  exit 2
fi

fail=0
while read -r sha; do
  [[ -n "$sha" ]] || continue
  author=$(git log -1 --format='%ae' "$sha")
  # Dependabot commits cannot carry a human sign-off; skip them.
  if [[ "$author" == "49699333+dependabot[bot]@users.noreply.github.com" ]]; then
    continue
  fi
  if ! git log -1 --format='%(trailers:key=Signed-off-by,valueonly)' "$sha" \
      | grep -Fqi -- "<$author>"; then
    echo "DCO: $(git log -1 --format='%h %s' "$sha") lacks 'Signed-off-by: ... <$author>'" >&2
    fail=1
  fi
done < <(git rev-list --no-merges "$1")

if [[ $fail -ne 0 ]]; then
  echo "Fix with: git rebase --signoff <base>   (then force-push)" >&2
  exit 1
fi
echo "DCO: ok"
