
#!/usr/bin/env bash

# backlabel - native kernel hardening
# Default operation: read-only inspection.

set -euo pipefail
export LC_ALL=C

if [[ ! -r /etc/os-release ]] ||
   ! grep -qx 'ID=arch' /etc/os-release; then
    printf 'Arch Linux is required.\n'
    exit 1
fi

if [[ "$EUID" -ne 0 ]]; then
    printf 'Root access is required.\n'
    exit 1
fi

mode="${1:---inspect}"
config="/etc/sysctl.d/90-backlabel-hardening.conf"

case "$mode" in
    --inspect|--apply)
        ;;
    *)
        printf 'Usage: bash hardening.sh [--inspect|--apply]\n'
        exit 1
        ;;
esac

printf '\n=== Existing kernel settings ===\n'

sysctl kernel.kptr_restrict
sysctl kernel.dmesg_restrict
sysctl kernel.yama.ptrace_scope
sysctl kernel.kexec_load_disabled

printf '\n=== Proposed configuration ===\n'

desired='kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1'

printf '%s\n' "$desired"

if [[ "$mode" == "--inspect" ]]; then
    printf '\nInspection completed. No changes performed.\n'
    exit 0
fi

if [[ -e "$config" || -L "$config" ]]; then
    printf '\nExisting configuration detected: %s\n' "$config"
    printf 'Review manually before proceeding.\n'
    exit 1
fi

printf '\nReview compatibility with existing workloads.\n'

read -r -p 'Type HARDEN to authorise: ' approval

if [[ "$approval" != "HARDEN" ]]; then
    printf 'Hardening cancelled.\n'
    exit 0
fi

install -d -m 0755 /etc/sysctl.d

(
    umask 022
    set -o noclobber
    printf '%s\n' "$desired" > "$config"
)

chown root:root "$config"
chmod 0644 "$config"

printf '\n=== Applying kernel settings ===\n'

sysctl -p "$config"

printf '\n=== Runtime verification ===\n'

sysctl kernel.kptr_restrict
sysctl kernel.dmesg_restrict
sysctl kernel.yama.ptrace_scope

printf '\nConfiguration written to %s\n' "$config"
printf 'Independent post-reboot verification required.\n'
