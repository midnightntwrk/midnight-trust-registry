#!/usr/bin/env bash
set -euo pipefail

output="${1:?artifact output directory required}"
run_id="${2:?prepare run ID required}"
revision="${3:?source revision required}"
branch="${4:?release branch required}"
artifact="$(node scripts/resolve-keyless-prepare-run.mjs "$GITHUB_REPOSITORY" "$run_id" "$revision" "$branch")"
artifact_id="$(jq -er '.id' <<< "$artifact")"
digest="$(jq -er '.sha256' <<< "$artifact")"
mkdir "$output"
archive="$(mktemp)"
trap 'rm -f "$archive"' EXIT
gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/$artifact_id/zip" > "$archive"
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check
unzip -Z1 "$archive" | node scripts/check-keyless-npm-archive-list.mjs
unzip -q "$archive" -d "$output"
printf 'Verified preparation run %s artifact %s SHA-256 %s\n' "$run_id" "$artifact_id" "$digest"
