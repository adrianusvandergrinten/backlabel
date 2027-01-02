#!/usr/bin/env bash
# Build an inert installation tree from exact committed Git objects.
# The reviewed checkout must be controlled by the operator who stages the tree.
# Does not touch /etc, /usr/local, /var/lib, sudoers or live trust.
set -euo pipefail
umask 077
if [[ $# != 2 ]]; then
    echo 'Usage: bash operational/stage.sh REVIEWED_COMMIT NEW_STAGE_DIRECTORY' >&2
    exit 2
fi
commit=$1
destination=$2
[[ $commit =~ ^[0-9a-f]{40}$ ]]
repo=$(git rev-parse --show-toplevel)
[[ $(git -C "$repo" rev-parse HEAD) == "$commit" ]]
[[ -z $(git -C "$repo" status --porcelain --untracked-files=all) ]]
# Deliberately refuse live paths; administrator later installs the independently
# staged tree after separate deployment authorization.
destination=$(realpath -m -- "$destination")
[[ "$destination" == /tmp/* || "$destination" == /var/tmp/* ]]
[[ ! -e "$destination" && ! -L "$destination" ]]
mkdir -m 0700 -- "$destination"
for dir in operational identity schemas system; do
    mkdir -m 0700 -- "$destination/$dir"
done
files=(
    backlabel.json
    operational/{broker,admin,launch,protocol,gate,inspection,trust_lifecycle}.py
    identity/{enrollment,formats,trust,validate,validate_authority,validate_semantics}.py
    schemas/{authorization,execution,identity-registry,identity,instance,verification}.schema.json
    system/inspect.sh
)
for file in "${files[@]}"; do
    git -C "$repo" cat-file blob "$commit:$file" > "$destination/$file"
done
python3 -IB - "$destination" "$commit" "${files[@]}" <<'PY'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
manifest = {"repository_commit": sys.argv[2], "files": {
    name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in sys.argv[3:]
}}
(root / "installation.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
PY
printf 'STAGED ONLY: %s\n' "$destination"
printf 'Reviewed commit: %s\n' "$commit"
