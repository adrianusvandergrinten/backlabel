
#!/usr/bin/env bash

# backlabel - initial system inspection
# Read-only procedure. No configuration changes.

set -u
export LC_ALL=C

section() {
    printf '\n=== %s ===\n' "$1"
}

inspect() {
    if command -v "$1" >/dev/null 2>&1; then
        "$@" || printf 'Inspection returned a non-zero status.\n'
    else
        printf 'Command unavailable: %s\n' "$1"
    fi
}

section "backlabel system inspection"
inspect date -u

section "Operating system"

if [[ ! -r /etc/os-release ]]; then
    printf 'Unable to identify operating system.\n'
    exit 1
fi

cat /etc/os-release

if ! grep -qx 'ID=arch' /etc/os-release; then
    printf 'Arch Linux is required.\n'
    exit 1
fi

section "Administrative authority"

inspect id

if [[ "$EUID" -ne 0 ]]; then
    printf 'Root access is required.\n'
    exit 1
fi

section "Kernel"
inspect uname -srmo

section "Virtualisation"
inspect systemd-detect-virt

section "Processor"
inspect lscpu

section "Processor vulnerability status"

for file in /sys/devices/system/cpu/vulnerabilities/*; do
    [[ -r "$file" ]] || continue
    printf '%s: ' "${file##*/}"
    cat "$file"
done

section "Memory"
inspect free -h

section "Storage devices"
inspect lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS

section "Filesystem capacity"
inspect df -hT

section "RAID status"

if [[ -r /proc/mdstat ]]; then
    cat /proc/mdstat
else
    printf 'Linux software RAID status unavailable.\n'
fi

section "Network interfaces"
inspect ip -brief link
inspect ip -brief address

section "Network routing"
inspect ip -4 route
inspect ip -6 route

section "Listening sockets"
inspect ss -lntu

section "Package management"
inspect pacman --version

section "Git availability"
inspect git --version

section "System service health"
inspect systemctl is-system-running
inspect systemctl --failed --no-pager

section "Time configuration"
inspect timedatectl status

section "Inspection completed"

printf 'No configuration changes performed.\n'
printf 'Review findings before proceeding.\n'
