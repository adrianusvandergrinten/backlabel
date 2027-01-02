#!/usr/bin/env bash
# backlabel identity capability assessment
set -u
export LC_ALL=C
failed=0
for tool in bash ssh-keygen openssl jq python3 flock sha256sum uuidgen mktemp rm; do
    if command -v "$tool"; then :; else
        printf 'Missing: %s\n' "$tool"
        failed=1
    fi
done
if (( failed )); then exit 1; fi
bash --version | head -n 1
jq --version
python3 --version
openssl version
flock --version
sha256sum --version | head -n 1
uuidgen --version
python3 -B -c 'from importlib.metadata import version; from jsonschema import Draft202012Validator, FormatChecker; from referencing import Registry; print("jsonschema", version("jsonschema")); assert not Draft202012Validator({"format":"uuid"}, format_checker=FormatChecker()).is_valid("invalid"); assert not Draft202012Validator({"format":"date-time"}, format_checker=FormatChecker()).is_valid("invalid")' || exit 1
printf 'Capability assessment passed; functional tests remain required.\n'
