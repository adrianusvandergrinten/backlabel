#!/usr/bin/env bash
# backlabel disposable cryptographic tests
set -euo pipefail
export LC_ALL=C
umask 077
if (( EUID == 0 )); then printf 'Run as a non-root user.\n' >&2; exit 1; fi
work=$(mktemp -d /tmp/backlabel-identity-test.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
ssh-keygen -q -t ed25519 -N '' -f trusted
ssh-keygen -q -t ed25519 -N '' -f untrusted
printf 'test %s\n' "$(cat trusted.pub)" > allowed_signers
printf '%s\n' '{"purpose":"backlabel-functional-test"}' > record.json
printf '%s\n' '{"purpose":"altered"}' > altered.json
ssh-keygen -Y sign -f trusted -n backlabel.authorization record.json
ssh-keygen -Y sign -f untrusted -n backlabel.authorization altered.json
ssh-keygen -k -f revoked_keys trusted.pub
check() {
    local label=$1 expected=$2 payload=$3 status=0
    shift 3
    ssh-keygen -Y verify -f allowed_signers "$@" < "$payload" || status=$?
    if [[ "$status" != "$expected" ]]; then
        printf 'FAIL: %s (status %s, expected %s)\n' "$label" "$status" "$expected" >&2
        exit 1
    fi
    printf 'PASS: %s\n' "$label"
}
check valid 0 record.json -I test -n backlabel.authorization -s record.json.sig
check altered 255 altered.json -I test -n backlabel.authorization -s record.json.sig
check wrong_namespace 255 record.json -I test -n backlabel.execution -s record.json.sig
check unauthorized_principal 255 record.json -I other -n backlabel.authorization -s record.json.sig
check untrusted_key 255 altered.json -I test -n backlabel.authorization -s altered.json.sig
check revoked_key 255 record.json -I test -n backlabel.authorization -s record.json.sig -r revoked_keys
printf 'Six cryptographic tests passed. No operational authority established.\n'
