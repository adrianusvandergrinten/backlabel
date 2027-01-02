#!/usr/bin/env bash
# One consolidated reference verification procedure; no root or live dispatch.
set -euo pipefail
export LC_ALL=C
export PYTHONDONTWRITEBYTECODE=1
if (( EUID == 0 )); then
    echo 'BLOCKED: run as the ordinary repository owner, never as root' >&2
    exit 2
fi
if [[ $# != 1 || ! $1 =~ ^[0-9a-f]{40}$ ]]; then
    echo 'Usage: bash operational/reference.sh REVIEWED_COMMIT' >&2
    exit 2
fi
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
commit=$(git rev-parse HEAD)
[[ "$commit" == "$1" ]] || { echo 'BLOCKED: commit mismatch'; exit 2; }
[[ -z $(git status --porcelain --untracked-files=all) ]] || { echo 'BLOCKED: checkout not clean'; exit 2; }
printf 'Reference commit: %s\n' "$commit"
# An environment inspection is read-only. Report unmet capabilities distinctly.
status=0
bash identity/inspect.sh || status=1
bash identity/test.sh || status=1
for test in identity/test_{formats,validation,semantics,authority,trust,persistence,execution,integration}.py \
            operational/test_{inspection,gate,operational}.py; do
    printf '\n=== %s ===\n' "$test"
    python3 -B "$test" || status=1
done
# Exercise the exact-object staging procedure without installation.
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
bash operational/stage.sh "$commit" "$scratch/staged" || status=1
if [[ $status == 0 ]]; then
    echo 'PASS: consolidated isolated reference suite'
    echo 'NOT VERIFIED: installed root ownership, real sudo boundary, live Arch inspection or power-loss recovery'
else
    echo 'BLOCKED: one or more reference checks failed; do not deploy' >&2
fi
exit "$status"
