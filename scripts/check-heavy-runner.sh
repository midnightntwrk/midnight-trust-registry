#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]] \
  || ! grep -Fxq 'ID=ubuntu' /etc/os-release \
  || ! grep -Eq '^VERSION_ID="?24\.04"?$' /etc/os-release; then
  echo 'Registry heavy jobs require a GitHub-hosted Ubuntu 24.04 x64 image.' >&2
  exit 1
fi
