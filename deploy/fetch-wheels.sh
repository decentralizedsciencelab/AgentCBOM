#!/bin/sh
# Download the exact wheels named in the lock files (no dependency resolution:
# the lock files are complete freezes of the environments used for the runs).
set -eu
cd "$(dirname "$0")/.."
for v in 314:3.14.6:requirements-agent.lock.txt 315:3.15.2:requirements-servers.lock.txt; do
  tag=${v%%:*}; rest=${v#*:}; py=${rest%%:*}; lock=${rest#*:}
  uv venv -q -p "$py" --seed "/tmp/agentcbom-dl$tag"
  "/tmp/agentcbom-dl$tag/bin/pip" download -q --no-deps -r "$lock" -d "deploy/wheels/cp$tag"
done
echo "wheels in deploy/wheels"
