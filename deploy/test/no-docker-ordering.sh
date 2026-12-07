#!/usr/bin/env bash
# The root agent unit and every agent drop-in must never order against Docker
# or containerd (contracts §f.3 rule 1): env-restore sits Before=docker.service,
# so an agent edge to Docker closes a boot cycle.
#
# Usage: deploy/test/no-docker-ordering.sh [SYSTEMD_DIR]   (default deploy/systemd)
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
dir=${1:-$root/deploy/systemd}

unit="$dir/aio-ops-agent.service"
[ -f "$unit" ] || { echo "no-docker-ordering: $unit not found" >&2; exit 2; }

files=("$unit")
shopt -s nullglob
files+=("$dir"/aio-ops-agent.service.d/*.conf)

pattern='^[[:space:]]*(After|Before|Requires|Requisite|Wants|BindsTo|PartOf|Upholds)[[:space:]]*=.*(docker\.service|docker\.socket|containerd\.service)'
bad=0
for f in "${files[@]}"; do
	# systemd joins a line ending in a backslash with the next one (as a space).
	joined=$(sed -e ':a' -e '/\\$/{N;s/\\\n/ /;ba' -e '}' "$f") || { echo "no-docker-ordering: cannot read $f" >&2; exit 2; }
	rc=0
	hits=$(printf '%s\n' "$joined" | grep -nE "$pattern") || rc=$?
	case "$rc" in
	0) printf '%s\n' "$hits" | sed "s|^|no-docker-ordering: $f:|" >&2; bad=1 ;;
	1) ;;
	*) echo "no-docker-ordering: grep failed (exit $rc) on $f" >&2; exit 2 ;;
	esac
done

if [ "$bad" -ne 0 ]; then
	echo "no-docker-ordering: the agent must not be ordered against docker.service, docker.socket or containerd.service" >&2
	exit 1
fi
echo "no-docker-ordering: ok (${#files[@]} files)"
