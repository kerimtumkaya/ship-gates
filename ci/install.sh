#!/bin/sh
# Installs the gate tools on a GitHub-hosted Linux x64 runner. Every version is pinned, and the
# binaries are checked against their SHA-256.
# The linters go into the Python that runs the repository's tests; semgrep gets an environment of its own.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
bin="${1:?usage: install.sh <bin folder>}"
mkdir -p "$bin"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch() {  # url sha256 file
  curl -fsSL --retry 3 -o "$tmp/$3" "$1"
  echo "$2  $tmp/$3" | sha256sum -c - >/dev/null
}

fetch https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks.tar.gz
tar -xzf "$tmp/gitleaks.tar.gz" -C "$bin" gitleaks
fetch https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64 \
  57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f osv-scanner
install -m 755 "$tmp/osv-scanner" "$bin/osv-scanner"

python -m pip install -q -r "$here/tools.txt"
python -m venv "$bin/semgrep-env"
"$bin/semgrep-env/bin/pip" install -q semgrep==1.190.0
ln -sf "$bin/semgrep-env/bin/semgrep" "$bin/semgrep"
