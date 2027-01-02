# System

The system module establishes the native Arch Linux foundation of an independent backlabel instance.

## Prerequisites

- Existing Arch Linux installation
- Root access
- Internet connectivity

No particular hosting provider, hardware configuration or virtualisation platform is required by design.

## Bootstrap

Complete [system.00 in the repository bootstrap instructions](../README.md#bootstrap) before running the system procedures. Establish or reuse an explicitly authorised non-root repository owner before cloning. Keep administrative privileges and login configuration separate. Record the repository commit locally. The first executable procedure is `system.01` (`bash inspect.sh`), which requires root authority and is read-only.

## Scope

- Initial system inspection
- Package management
- Kernel configuration
- Processor microcode
- Processor vulnerability assessment
- System hardening
- System service integrity
- Time synchronisation
- Independent verification

## Procedures

| Procedure | Purpose |
|---|---|
| inspect.sh | Read-only inspection of the existing system |
| packages.sh | Package management and system preparation |
| hardening.sh | Authorised system hardening |
| verify.sh | Independent verification of the resulting system |

## Implementation

Inspect the existing system before applying any modifications.

Configuration procedures must accommodate the actual characteristics of the underlying infrastructure.

Hardware-specific and provider-specific requirements must be identified rather than assumed.

Apply the same assessment methodology to existing Arch Linux installations on physical, virtual and cloud infrastructure. Assess applicable requirements for package consistency, boot configuration, storage integrity, security and recovery. Select checks appropriate to the actual environment; for example, physical RAID and firmware checks may not apply to a virtual guest. Preserve configurations that already satisfy the requirements. Record satisfied requirements without modification, non-applicable requirements with their rationale, and unresolved requirements without claiming success. Apply only necessary, explicitly authorised remediation.

The physical reference implementation is evidence for its own environment, not a mandatory hardware configuration or proof of applicability to every installation. Independent validation across infrastructure types remains outstanding.

Preserve administrative access and recovery capabilities throughout implementation.

All consequential changes require human authorisation.

## Package repository assessment and remediation (system.02)

Perform this assessment before authorising a package upgrade. Prefer stable repositories and enable additional repositories only for established operational requirements. Multilib is not universally prohibited.

### Read-only assessment

Review the effective repositories and configuration, including any included configuration files:

```bash
pacman-conf --repo-list
cat /etc/pacman.conf
pacman -Dk
```

Keep private repository details local. Review repository ordering, signature policy, package exclusions and testing repository compatibility. If multilib and multilib-testing are both enabled, inspect installed packages and cached repository membership:

```bash
pacman -Qq | grep '^lib32-'
pacman -Sl multilib multilib-testing | grep '\[installed'
```

Adapt the repository names to the enabled repositories. Check command errors separately from an empty match result (grep status 1); a missing or unreadable database is not evidence of absence. Review installed package dependencies and operational requirements. Cached membership does not establish historical package provenance or current upstream versions. Review installed versions against coherent repository metadata before any upgrade; do not refresh databases in isolation and then install individual packages.

### Conditional remediation

If assessment establishes that additional repositories are unnecessary, propose disabling them. If testing packages or dependencies may remain, stop and establish a coherent migration plan before upgrading. Disabling a repository does not downgrade installed packages. Do not remove packages or automatically downgrade the system.

Obtain explicit human authorisation for the exact configuration change. Preserve administrative and recovery access. Ensure no package transaction is running. As root, preserve the original configuration with a unique backup and verify it before editing:

```bash
backup=$(mktemp /etc/pacman.conf.backlabel.XXXXXXXX)
cp -a -- /etc/pacman.conf "$backup"
cmp -- /etc/pacman.conf "$backup"
printf 'Recovery backup: %s\n' "$backup"
```

Execute each command only after the preceding command succeeds; stop on failure. Record the backup path privately. If included files require changes, preserve and verify those files separately before editing.

Use an available trusted text editor to comment out only the authorised repository headers and their associated directives. For an instance that requires neither multilib repository, the relevant entries may become:

```ini
#[multilib-testing]
#Include = /etc/pacman.d/mirrorlist

#[multilib]
#Include = /etc/pacman.d/mirrorlist
```

Do not alter unrelated options. Review the exact difference and verify the resulting effective repositories and local package database:

```bash
diff -u -- "$backup" /etc/pacman.conf
pacman-conf --repo-list
pacman -Dk
```

A diff status of 1 indicates differences; a higher status indicates an error. If verification fails or unexpected differences appear, stop. With human authorisation, restore the recorded original configuration (and any changed included files) before package transactions, and repeat verification:

```bash
cp -a -- "$backup" /etc/pacman.conf
cmp -- "$backup" /etc/pacman.conf
pacman-conf --repo-list
pacman -Dk
```

Configuration restoration alone cannot undo a package transaction. Review package version consistency, upstream Arch Linux notices, kernel and microcode changes, and recovery arrangements before separately authorising a coherent full upgrade. No automatic reboot or package transaction is part of this remediation.

### Reference assessment status

A maintainer-reported read-only assessment at revision `9c0d04551fc57d2efa455d2a7fe14da45c0d00f2` found multilib-testing enabled without core-testing or extra-testing. No installed lib32-prefixed packages or installed names matching the cached multilib repositories were reported. No operational multilib requirement was identified. A stable core and extra configuration was proposed for this instance, subject to further assessment and separate authorisation. Historical provenance and upstream currency remain unresolved. The subsequent authorised reference remediation used commit `51a392f64ec0e755fe5779c46a1f1c89fb07c102`. Administrative access and absence of an active package transaction were checked. The original configuration was preserved and compared successfully. Only the two multilib repository headers and their associated Include directives were commented out. The effective repositories were verified as core and extra, and `pacman -Dk` reported no database errors. No package transaction was performed. The recovery copy remains local. This is a successful maintainer-reported reference execution, not independent verification. Rollback remains untested. Operators whose repository configuration already meets their operational requirements need not repeat the modification.

### Post-remediation package consistency assessment

After verifying the effective repository configuration and local database integrity, inspect installed packages against the cached metadata of the remaining repositories. These checks do not require root authority:

```bash
pacman -Qm
pacman -Qu
pacman -Sl core extra | grep '\[installed:'
```

Adapt the repository names to the actual enabled repositories. The first command lists foreign packages (installed names absent from the configured cached sync databases); the second lists cached upgrades; the third identifies installed versions differing from corresponding cached repository versions, in either direction. Check command errors separately from empty results. For the pipeline, inspect Bash's `PIPESTATUS` immediately: pacman must succeed and grep status 1 means no matches. Do not treat missing or unreadable databases as a successful assessment. Review any reported differences individually, including intentional foreign packages and repository priority; do not automatically remove or downgrade packages.

At revision `2f19515a5af4539cd6bc5afbc7828ccb144fb54b`, the maintainer reported no output or visible errors from all three commands after remediation to core and extra. This supports local cached package consistency; individual exit statuses were not recorded. No additional system modification or package transaction was performed. Historical package provenance, upstream currency, independent verification and upgrade readiness remain unresolved. Review upstream notices, boot and kernel configuration, processor microcode, storage health and recovery access before authorising a full upgrade. Do not refresh sync databases in isolation and then install individual packages.

## Infrastructure-aware storage health assessment (system.02)

Before authorising an upgrade, assess storage availability, integrity indicators, redundancy and independent recovery capability. Identify the actual infrastructure and applicable storage technology. RAID and SMART are not universal prerequisites. For virtual or managed storage, assess guest-visible health, capacity, provider-supported diagnostics and recovery arrangements; document unavailable physical-device evidence as unresolved or not applicable with rationale.

### Passive inspection

Use appropriate existing tools. Do not install diagnostic packages without separate authorisation. Example read-only checks for a Linux software RAID system:

```bash
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS
lsblk -o NAME,PTTYPE,PARTTYPE,FSTYPE
findmnt --target /boot
cat /proc/mdstat
```

For an identified software RAID array, inspect its details with administrative authority, substituting its actual device path:

```bash
mdadm --detail /dev/md0
```

Review expected, active, working and failed members, synchronization and recovery state. A clean array does not establish physical disk health, bootloader redundancy or independent backups. Do not repartition solely because a working member has a generic partition type.

For identified physical SATA devices with SMART support, use the following examples as root, substituting verified device paths:

```bash
lsblk -d -o NAME,MODEL,SIZE,ROTA,TRAN
smartctl -H /dev/sda
smartctl -A /dev/sda
smartctl -l error -l selftest /dev/sda
smartctl -c /dev/sda
```

Repeat for each relevant device. Adapt diagnostics for NVMe, SAS or other storage. Review smartctl exit status as a bitmask, not a simple pass/fail; investigate unsupported commands, unavailable evidence and reported errors. Interpret vendor-specific attributes using device-specific documentation. Review media and communication errors, temperatures, wear, operating hours and diagnostic history. A passing health flag is not a reliability guarantee. Historical self-test counters may wrap; do not infer an exact test date from them alone. Keep identifiers and raw evidence private.

### Conditional active diagnostics

Fresh self-tests may be appropriate when supported and justified by the assessment. Confirm verified backup and recovery arrangements, stable array health, absence of rebuild or other conflicting maintenance, workload tolerance and correct device identity. Stop if prerequisites are unresolved. Obtain explicit human authorisation before starting any test. Tests may affect performance and are not a substitute for backups.

For the reference two-member SATA RAID1 architecture, test one physical member at a time. Example for the first authorised member:

```bash
smartctl -t long /dev/sda
```

Review the command result and reported polling time. Wait for completion, using read-only status and log checks:

```bash
smartctl -c /dev/sda
smartctl -l selftest -l error /dev/sda
smartctl -H /dev/sda
smartctl -A /dev/sda
cat /proc/mdstat
mdadm --detail /dev/md0
```

Verify a new completed test entry, not merely an old passing result. If the test fails, is interrupted, remains in progress, reports new concerning errors, or array health deteriorates, stop and review; do not start the next member. Only after satisfactory completion and array verification, repeat for the second authorised member using its actual device path. Verify both members and the array at the end. No automatic repair, disk replacement, RAID modification or reboot is permitted by this procedure.

### Reference assessment status

At revision `07e2d6753b9ce4b3c6156e769f58c71ceb0ec61e`, the maintainer reported a physical GPT/Legacy BIOS system with a clean two-member software RAID1 root array, both members active and synchronized. Both SATA SSDs reported passing SMART health, no logged errors, no reported reallocated or pending sectors, and no listed attribute threshold failures. High accumulated operating hours and differing historical wear and shutdown counters warrant review. Existing extended self-test logs reported successful historical tests; their recency is not established (lifetime counters may wrap). Both devices support extended tests with a reported two-minute polling interval. No new tests, storage modifications or repairs were performed. Independent recovery, boot redundancy, manufacturer-specific endurance interpretation and fresh diagnostic verification remain unresolved. This is maintainer-reported evidence, not independent validation.

## Dependencies

Use native Arch Linux facilities wherever possible.

Introduce additional packages only where required for an established operational purpose.

## Verification

Distinguish between existing system conditions, proposed changes, implemented changes and independently verified results.

The presence of a procedure does not establish that its implementation has been verified.

## Reference execution findings

The reference execution on physical infrastructure used commit `80810b5361425c16bd302ef505efff58f061efaf`. This is a maintainer-reported execution, not independent third-party verification.

- system.00: repository acquisition as a non-root owner succeeded with Git already installed and a newly created local account. The missing-Git and virtual infrastructure paths remain untested.
- system.01: read-only inspection completed. No virtualisation was detected; the non-zero detection status is expected in that case. Processor mitigation information and active RAID members were reported, but microcode currency, disk health, backups and firewall protection were not established.
- system.02: read-only package inspection completed; the local database consistency check reported no errors, and no foreign packages or cached upgrades were listed. A testing repository was enabled. Processor-specific microcode and an LTS kernel were installed. Multiple firewall management packages were present. No upgrade or configuration change was performed.

### Outstanding assessment requirements

- Distinguish expected diagnostic exit statuses from failures.
- Assess processor-specific microcode installation, loading and currency, and interpret mitigation reports.
- Assess storage redundancy, disk health and independent recovery arrangements.
- Identify listening services and active firewall rules; assess configuration conflicts before changing services.
- Review repository compatibility and installed package dependencies before changing repository configuration. Do not assume that testing or multilib repositories can safely be removed.
- Distinguish cached package information from upstream currency. Review upstream notices, kernel changes and recovery access before an authorised full upgrade.
- Provide kernel replacement protection, failure recovery and rollback, and post-reboot persistence verification.
- Provide sanitised inspection reporting; do not publish raw instance-specific evidence.
- Validate reproducibility on independent infrastructure and with different intelligence providers or without AI.

These requirements are not implemented or verified merely by being documented. Do not proceed with consequential changes until relevant findings and prerequisites have been reviewed and human authorisation obtained.

## Development status

This module is under active development. Individual procedures are reviewed and verified separately.
