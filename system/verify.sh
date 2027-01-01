
#!/usr/bin/env bash

# backlabel - independent system verification
# Read-only procedure.

set -u
export LC_ALL=C

passed=0
failed=0
review=0

pass() {
    printf '[PASS] %s\n' "$1"
    passed=$((passed + 1))
}

fail() {
    printf '[FAIL] %s\n' "$1"
    failed=$((failed + 1))
}

review_required() {
    printf '[REVIEW] %s\n' "$1"
    review=$((review + 1))
}

check_sysctl() {
    local parameter="$1"
    local expected="$2"
    local actual

    if ! actual=$(sysctl -n "$parameter" 2>/dev/null); then
        fail "$parameter unavailable"
    elif [[ "$actual" == "$expected" ]]; then
        pass "$parameter = $actual"
    else
        fail "$parameter = $actual; expected $expected"
    fi
}

printf '\n=== backlabel system verification ===\n'

if [[ -r /etc/os-release ]] &&
   grep -qx 'ID=arch' /etc/os-release; then
    pass "Arch Linux detected"
else
    fail "Arch Linux required"
    exit 1
fi

if [[ "$EUID" -eq 0 ]]; then
    pass "Root authority confirmed"
else
    fail "Root authority required"
    exit 1
fi

printf '\n=== Package integrity ===\n'

if pacman -Dk; then
    pass "Package database consistency"
else
    fail "Package database consistency"
fi

printf '\n=== Kernel hardening ===\n'

check_sysctl kernel.kptr_restrict 2
check_sysctl kernel.dmesg_restrict 1
check_sysctl kernel.yama.ptrace_scope 1

printf '\n=== System service health ===\n'

state=$(systemctl is-system-running 2>/dev/null)

if [[ "$state" == "running" ]]; then
    pass "System state: running"
else
    fail "System state: ${state:-unknown}"
fi

systemctl --failed --no-pager

printf '\n=== Processor vulnerability assessment ===\n'

found=0

for file in /sys/devices/system/cpu/vulnerabilities/*; do
    [[ -r "$file" ]] || continue

    found=1
    status=$(cat "$file")

    case "$status" in
        "Not affected")
            pass "${file##*/}: $status"
            ;;
        Vulnerable*)
            fail "${file##*/}: $status"
            ;;
        *)
            review_required "${file##*/}: $status"
            ;;
    esac
done

if [[ "$found" -eq 0 ]]; then
    review_required "CPU vulnerability information unavailable"
fi

printf '\n=== Time synchronisation ===\n'

synchronised=$(timedatectl show \
    -p NTPSynchronized --value 2>/dev/null)

if [[ "$synchronised" == "yes" ]]; then
    pass "System time synchronised"
else
    review_required "Time synchronisation not confirmed"
fi

printf '\n=== Verification summary ===\n'

printf 'Passed:          %s\n' "$passed"
printf 'Failed:          %s\n' "$failed"
printf 'Review required: %s\n' "$review"

printf '\nNo configuration changes performed.\n'

if [[ "$failed" -gt 0 ]]; then
    exit 1
elif [[ "$review" -gt 0 ]]; then
    exit 2
fi

exit 0
