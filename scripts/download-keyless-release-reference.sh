#!/usr/bin/env bash
set -euo pipefail

output="${1:?reference output directory required}"
mkdir "$output"
gh api repos/midnightntwrk/midnight-trust-registry/actions/artifacts/16111008005/zip > "$output/reference.zip"
printf '%s  %s\n' '69412b52af788bfd77e91d8f13746fd4718cb3e0d63ece696c63fda2b557f2c6' "$output/reference.zip" | sha256sum --check
unzip -q "$output/reference.zip" -d "$output"
