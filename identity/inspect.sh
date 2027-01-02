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
identity_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || exit 1
PYTHONPATH="$identity_dir" python3 -B - <<'PY' || exit 1
try:
    from importlib.metadata import version
    from jsonschema import Draft202012Validator, FormatChecker
    from referencing import Registry
    from formats import format_checker, SAMPLES
    print("jsonschema", version("jsonschema"))
except Exception as exc:
    print("FAIL: schema validation capability (" + type(exc).__name__ + ")")
    raise SystemExit(1)

checker = format_checker()
failed = False
for fmt, valid in SAMPLES:
    try:
        validator = Draft202012Validator(
            {"type": "string", "format": fmt}, format_checker=checker
        )
        passed = (fmt in checker.checkers and validator.is_valid(valid)
                  and not validator.is_valid("invalid"))
    except Exception:
        passed = False
    print(("PASS: " if passed else "FAIL: ") + fmt + " format validation")
    failed = failed or not passed
raise SystemExit(1 if failed else 0)
PY
printf 'Capability assessment passed; functional tests remain required.\n'
