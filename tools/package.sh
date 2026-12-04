#!/bin/sh
# Builds one installable .skill archive per skill into dist/.
# Usage: sh tools/package.sh
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$root/dist"
cd "$root/skills"
for skill in */; do
  name="${skill%/}"
  rm -f "$root/dist/$name.skill"
  find "$name" -name "__pycache__" -prune -exec rm -rf {} +
  zip -qr "$root/dist/$name.skill" "$name"
  echo "dist/$name.skill"
done
