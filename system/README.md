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

## Boot-critical configuration and executable customization assessment (system.02)

Assess every existing Arch Linux installation before authorising kernel, bootloader or boot-image replacement or a planned reboot associated with remediation. This requirement applies to physical, virtual, cloud and independently provisioned installations, regardless of provider. Identify the actual firmware, bootloader, kernel, early userspace generator, root storage and recovery architecture. GRUB, mkinitcpio, RAID, separate microcode images and physical disk access are not universal prerequisites. Adapt checks to the actual boot chain, including direct EFI boot, unified kernel images or alternative initramfs generators where applicable. Record satisfied, not applicable (with rationale), and unresolved requirements separately.

### Passive inspection

Use existing tools and appropriate authority. Examples for an installation using GRUB and mkinitcpio:

```bash
uname -r
pacman -Q
findmnt --target /boot
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS
grub-script-check /boot/grub/grub.cfg
grub-probe --target=abstraction /boot
grub-probe --target=fs /boot
grub-probe --target=partmap /boot
cat /etc/default/grub
grep -E '^[[:space:]]*(menuentry|submenu|linux|linuxefi|initrd|initrdefi)[[:space:]]' /boot/grub/grub.cfg
cat /etc/mkinitcpio.conf
mkinitcpio -L
ls -l /etc/initcpio/hooks /etc/initcpio/install
```

Adapt paths and tools to the installed system; inspect applicable drop-ins, presets, boot entries, command line, firmware mode, kernel versions and actual mounted boot destinations. Check command exit statuses, distinguishing expected absent components from failures. Review hardware- and provider-specific parameters without automatically removing them, particularly console and storage settings. Verify applicable processor microcode configuration and actual loaded revision; distinguish configured files from embedded and loaded contents. Syntax checks and bootloader probes do not establish bootability or redundant bootloader installation.

### Executable provenance and generated images

Identify executable hooks, rules, generators and local overrides used in the actual boot chain. Inspect package ownership with `pacman -Qo /actual/path` and applicable package integrity checks (for example `pacman -Qkk package-name`); ownership is not proof of integrity, and an unmanaged file is not inherently defective. Read executable source without sourcing or running it. Assess dependencies, device assumptions, ordering, error handling, side effects and recovery behavior. Inspect actual generated images with the appropriate read-only inspection tool, for example:

```bash
lsinitcpio /boot/initramfs-linux-lts.img
```

Compare configured hooks with their actual generated artifacts; build-time hooks may contribute binaries, modules or rules rather than a same-named runtime script. For software RAID with mkinitcpio, inspect applicable native assembly hooks, udev rules, array configuration and embedded artifacts. Example paths, only where present:

```bash
pacman -Qo /usr/lib/initcpio/install/mdadm_udev
pacman -Qo /usr/lib/udev/rules.d/63-md-raid-arrays.rules
pacman -Qo /usr/lib/udev/rules.d/64-md-raid-assembly.rules
cat /usr/lib/initcpio/install/mdadm_udev
cat /usr/lib/udev/rules.d/63-md-raid-arrays.rules
cat /usr/lib/udev/rules.d/64-md-raid-assembly.rules
cat /etc/mdadm.conf
```

Keep raw evidence, identifiers and credentials private. Do not execute discovered custom hooks as diagnostics.

### Risk classification and conditional remediation

Prefer native package-managed mechanisms where they satisfy operational requirements. Preserve justified customizations; document their purpose, provenance where known, dependencies and side effects. Distinguish ordinary boot-time activation or assembly from destructive remediation. Unattended forced storage recovery, metadata erasure or array recreation without human authorisation is incompatible with the operational requirements. If hazardous behavior is identified, stop planned upgrades, boot-image replacement and deliberate reboot pending a reviewed remediation and recovery plan. Do not automatically delete hooks, edit package-owned rules, regenerate images, reinstall bootloaders or change storage metadata.

Before any authorised boot-critical change, verify independent backup and recovery access, identify the exact affected files and boot targets, preserve a recoverable known configuration and artifacts, establish a rollback and boot verification plan, and review applicable upstream notices. Validate a proposed replacement without overwriting the working boot image where feasible. Presence of native components does not prove that removing a customization will boot successfully. Record unresolved risks explicitly; a successful controlled boot and post-boot checks are separate verification steps. No automatic reboot or destructive repair is authorised by this assessment.

### Reference assessment status

At revision `e608fdd02fc4593f685609bd37e0753c85aef4ee`, the maintainer reported a physical Legacy BIOS/GPT Arch Linux installation with GRUB, Linux LTS and software RAID1. GRUB probes recognized RAID and GPT; the syntax check reported no errors (exit status not captured). Provider-specific command-line and serial settings were observed; their necessity remains unresolved. Two unmanaged custom RAID hook files were identified, and the runtime hook was confirmed embedded in the current initramfs. Inspection identified forced assembly, hardcoded virtual-device assumptions and a conditional destructive metadata/recreation fallback. No evidence of actual damage or verified authorship was established. Native mkinitcpio RAID assembly and mdadm udev rules were package-owned and relevant modules, binaries, rules and array configuration were present in the image. Native-only bootability, package file integrity, bootloader redundancy, microcode integration and independent recovery remain unverified. No configuration changes, regeneration, upgrade or reboot were performed. Planned boot-critical changes remain blocked. These findings are maintainer-reported reference evidence, not independent validation or mandatory architecture.

## Processor microcode assessment (system.02)

Assess processor-specific microcode applicability on every existing Arch Linux installation. Determine the processor vendor, architecture and whether microcode management is controlled by the installation, firmware or underlying host. In virtual or managed environments, guest-visible revisions and mitigation reports may be incomplete; record host-managed requirements and unavailable evidence rather than requiring a guest microcode package. Neither a particular vendor package nor a boot delivery mechanism is universally required.

### Passive inspection

Use applicable existing tools and appropriate authority. Examples for an Intel x86 installation using mkinitcpio:

```bash
lscpu | grep -E 'Vendor ID:|Model name:|Stepping:'
pacman -Q intel-ucode
pacman -Qkk intel-ucode
grep '^microcode' /proc/cpuinfo | sort -u
lsinitcpio --early /boot/initramfs-linux-lts.img | grep -Ei 'microcode|GenuineIntel|AuthenticAMD'
journalctl -k -b --no-pager | grep -i microcode
```

Adapt package names, image paths and tools to the actual processor and boot chain. Review configured boot entries, early archives, separate microcode images, firmware delivery and runtime revision where available. Record command exit statuses, distinguishing absent matches from diagnostic failures; for pipelines inspect component statuses immediately. An empty archive or log search does not by itself establish failure. Review applicable processor vulnerability reports under /sys/devices/system/cpu/vulnerabilities/ and interpret them in the context of the processor, kernel and host.

Distinguish installed package files, generated boot artifacts and actually loaded revisions. Local package metadata checks do not establish independent cryptographic integrity or upstream currency. An early update log establishes a reported update, not necessarily its source when multiple delivery mechanisms exist. Compare applicable revisions with trusted vendor and distribution information before claiming currency. Do not remove a separate image merely because embedded microcode exists; assess actual boot ordering and compatibility first.

Record satisfied, not applicable (with rationale), and unresolved requirements separately. Keep raw instance evidence private. Any proposed package, firmware or boot configuration change requires separate human authorisation and applicable recovery and boot-critical prerequisites. Do not regenerate images or reboot as part of passive assessment.

### Reference assessment status

At revision `9ea88050030bec350dc2eeb9b20a1276ffc22897`, the maintainer reported an Intel physical reference installation with intel-ucode 20261110-1 installed. Local package verification reported 167 total files and zero altered files. The early initramfs archive contained kernel/x86/microcode/GenuineIntel.bin. The current boot journal reported an early update from 0xb4 to 0xf8 and SRBDS and GDS microcode mitigations. The configured GRUB entry also referenced a separate Intel microcode image. The source of the applied revision, necessity of the separate image, upstream currency and independent cryptographic verification remain unresolved. No configuration change, package transaction, image regeneration or reboot was performed during this assessment. Exit statuses were not recorded. These findings are maintainer-reported, not independent validation. Previously identified hazardous RAID customization and independent recovery requirements continue to block planned boot-critical changes.

### Processor vulnerability and SMT policy assessment

Where supported, inspect the running kernel's vulnerability reports and actual simultaneous multithreading (SMT) state using read-only commands:

```bash
grep -H . /sys/devices/system/cpu/vulnerabilities/*
cat /sys/devices/system/cpu/smt/active
cat /sys/devices/system/cpu/smt/control
cat /proc/cmdline
```

Adapt checks to the architecture and infrastructure. Distinguish reported mitigations, unaffected processors, explicit vulnerabilities, unknown or unavailable results and diagnostic failures. Interpret complete report strings, including conditional, per-process, virtualization and SMT-dependent protections; a mitigation label does not establish universal protection. Compare configured boot policy with the actual running command line and runtime state. Assess SMT policy against processor characteristics, workload, security requirements and host control; disabling SMT is not universally required. Preserve justified existing settings and review unresolved or adverse findings before proposing separately authorised changes. Do not publish raw command lines or instance identifiers. Runtime consistency does not establish persistence after a future reboot or complete processor security.

At revision `8525c5f471d7fbe923d82736056a7227a4f9e909`, the maintainer reported 19 vulnerability entries: 13 reporting mitigations, six reporting not affected and none explicitly reporting an unmitigated vulnerability. Conditional mitigations included speculative store bypass control via prctl and conditional IBPB; several reports identified disabled SMT. Runtime SMT active was 0, control was off, and the running command line contained nosmt, consistent with the previously inspected GRUB configuration. No processor configuration change or reboot was performed. Command exit statuses were not recorded. Upstream currency, comprehensive security, provider-specific parameter necessity, post-reboot persistence and independent verification remain unresolved. Existing boot-critical and recovery blockers remain in effect.

## Package transaction lifecycle and boot artifact protection (system.02)

Assess the consequences of package transactions, not merely the packages being installed, upgraded or removed. Apply this assessment to every existing Arch Linux installation, adapting to its actual kernel, boot chain, storage, services and infrastructure. No particular kernel, bootloader, initramfs generator, RAID configuration or fallback image is universally required.

### Passive inventory and provenance

Identify installed boot-critical packages, their local file verification results, effective generator configuration, presets, overrides and generated artifacts. Example commands for an installation using Linux LTS, GRUB, mkinitcpio and software RAID:

```bash
pacman -Qkk linux-lts linux-lts-headers grub mkinitcpio mdadm kmod
ls -la /etc/mkinitcpio.d/
ls -la /etc/mkinitcpio.conf.d/
cat /etc/mkinitcpio.d/linux-lts.preset
pacman-conf HookDir
ls -la /etc/pacman.d/hooks/
ls -la /usr/share/libalpm/hooks/
```

Adapt package names and paths; use appropriate read authority. Record exit statuses and distinguish absent optional directories from errors. Distinguish altered package files from modified package-designated backup configuration files, unmanaged executable customizations and generated artifacts. Zero altered files in a package summary does not negate separately reported backup-file differences or establish cryptographic integrity, configuration correctness or bootability.

Inspect all effective transaction hook directories, including precedence, overrides and disabled hooks. Review relevant triggers, target types, operations, execution timing, dependencies, failure options and invoked executables. Examples, where present:

```bash
cat /usr/share/libalpm/hooks/60-depmod.hook
cat /usr/share/libalpm/hooks/60-mkinitcpio-remove.hook
cat /usr/share/libalpm/hooks/90-mkinitcpio-install.hook
pacman -Qo /usr/share/libalpm/hooks/60-depmod.hook /usr/share/libalpm/hooks/60-mkinitcpio-remove.hook /usr/share/libalpm/hooks/90-mkinitcpio-install.hook /usr/share/libalpm/scripts/depmod /usr/share/libalpm/scripts/mkinitcpio
cat /usr/share/libalpm/scripts/depmod
cat /usr/share/libalpm/scripts/mkinitcpio
```

Read source without sourcing or executing discovered hooks, scripts, presets or configuration. Assess executable inputs, target handling, side effects, error propagation and recovery behavior. Package ownership and local metadata verification do not establish safe execution. Consider service restarts, administrative access, device management and other operational consequences in addition to boot artifacts.

### Protection and conditional execution

A transaction affecting firmware, storage utilities, generators or other dependencies may regenerate boot images without a kernel upgrade. Excluding kernel packages is not a general protection mechanism and must not be used to justify partial upgrades. Inspect the proposed transaction and applicable automatic actions before authorisation. Assess executable configuration inputs and whether a replacement image would preserve hazardous customizations. Distinguish a known existing hazard from a new hazard introduced by a transaction.

Before authorised consequential changes, verify independent recovery access and backups, actual mounted boot destinations, available space, recoverable matching kernel and boot artifacts, relevant configurations and a reviewed failure recovery and rollback plan. Account for package and module compatibility; a fallback image or copied kernel alone does not establish recovery. Assess whether replacement occurs before generation completes and whether failures can leave inconsistent artifacts. Do not assume shell error handling or package transaction success provides rollback. Where feasible, validate a proposed replacement separately without overwriting the working image. Review upstream notices and applicable package consistency requirements. Preserve justified native mechanisms; do not automatically disable hooks, restore defaults or remove customizations. Stop on unresolved consequential hazards. Verify resulting artifacts and service availability after an authorised transaction; controlled reboot and persistence verification require separate review and authorisation.

### Reference assessment status

At revision `e840cb639b6120048d4a2783f06ceb7ef5897b07`, the maintainer reported local package verification of linux-lts (7646 files), linux-lts-headers (21370), grub (1245), mkinitcpio (103), mdadm (41) and kmod (62), each with zero altered files in its summary. Together with the previously assessed intel-ucode (167), the reported total was 30634 files. Separate backup-file timestamp, size and checksum differences were reported for /etc/default/grub, /etc/mkinitcpio.conf and /etc/mdadm.conf. Their operational correctness remains subject to review. One Linux LTS preset enabled only the default image, with no active alternative configuration or UKI target; the configuration drop-in directory was empty. No separate fallback image was identified. The configured additional pacman hook directory was absent; standard hooks were present.

The inspected depmod and mkinitcpio transaction hooks and invoked scripts were package-owned by kmod and mkinitcpio. Static inspection identified module dependency generation and conditional metadata cleanup, preset creation/restoration, shell sourcing of configuration, kernel copying, boot artifact removal, and selective or general image regeneration. The mkinitcpio script can copy a kernel before generating its image; explicit rollback of the matching kernel/image pair was not established. The mdadm trigger can select presets using mdadm_udev, and other dependency changes can trigger regeneration without a kernel upgrade. Regeneration under the existing configuration could retain the previously identified hazardous unmanaged RAID hook; this is an existing customization, not a defect established in the native transaction scripts. No actual transaction, script execution test, configuration change, image regeneration or reboot was performed. Exit statuses were not recorded. Other transaction hooks, including those affecting SSH availability, require separate review. Independent recovery, native-only bootability, rollback and independent verification remain unresolved; planned consequential upgrades and reboot remain blocked.

## Infrastructure provisioning and administrative access assessment (system.02)

Assess existing provisioning mechanisms on every installation, including physical systems, virtual guests and cloud images. Neither cloud-init nor any provider, network manager, account name or storage layout is required. Distinguish absent or non-applicable mechanisms from unresolved inspection failures.

### Administrative access and transaction effects

Inspect effective SSH service units, drop-ins, package transaction hooks and invoked executables before changes that may affect access. Read scripts as data; do not execute or source excerpts. For OpenSSH and systemd installations, adapt these read-only examples to actual packages and units:

- `systemctl cat sshd.service`
- `systemctl show sshd.service -p ActiveState -p UnitFileState -p MainPID -p NRestarts -p NeedDaemonReload`
- `sshd -t` and `sshd -T` with appropriate administrative authority; record exit statuses and account for Match contexts using appropriate connection parameters.
- Inspect actual Include paths and ordering, authentication mechanisms, listening scope, account authority, forwarding and external key lookup. Compare with listening sockets and firewall policy.

Use package ownership and integrity diagnostics with sufficient read authority. Distinguish inaccessible files, expected local configuration changes and effective tmpfiles ownership policy from unexplained executable discrepancies. Local package metadata is not independent cryptographic verification. Configuration syntax and effective on-disk policy do not prove the running daemon uses that policy or that reconnection works.

Before authorised changes, establish a separate working administrative login, required privilege escalation, independent recovery, validated configuration, rollback and a controlled reconnection test. Preserve existing access. Do not automatically disable root/password access, restart services or alter firewall rules before prerequisites are met.

### Provisioning provenance and lifecycle

Where present, inspect provisioning service status, configuration, datasource policy, module frequency, execution records, markers and scripts. For cloud-init, `cloud-init status --long` and metadata-only listings of actual script directories are examples. Read relevant scripts individually without executing them. Keep credentials, hashes, addresses, hardware identifiers, instance IDs and raw logs private. Do not clear provisioning state, remove markers, rerun scripts or disable provisioning automatically.

Assess target selection, platform assumptions, error propagation, idempotence, destructive operations, bootloader writes, account changes, service reloads and reboot requests. Markers and successful exit statuses do not prove successful execution. Review historical logs where available; timestamps may be unreliable. Preserve markers that prevent destructive repetition. Treat unattended destructive storage operations or reboot requests as hazards requiring explicit review, independent recovery and human authorisation before consequential changes.

### Network and resource configuration

Identify configuration ownership, protection attributes, effective precedence and runtime authority. For sysctl-managed systems, inspect actual configuration files and query named parameters without assignments. A textual search does not exclude wildcard settings, later writers or userspace network management. Compare actual addresses and routes with intended policy without disclosing identifiers. A kernel parameter discrepancy is not itself a kernel binary integrity violation. Userspace network management may legitimately configure addresses and routes while native router advertisement processing is disabled.

Where applicable, inspect network manager service state, interface management and connection methods; compare available and total processors using `nproc` and `nproc --all`, and query supported/current interface channels using `ethtool -l` with the actual interface. Do not assume channel counts must equal processor counts. Assess swap availability and persistence against workload requirements without mandating swap. Do not change immutable attributes, apply sysctl settings, change channels, activate connections or reload services during inspection.

### Reference execution findings

Maintainer-reported physical reference execution at commit `0db27fd4f39269f428ad00e1d0acf639c9a5a4a6`; not independently verified.

OpenSSH upgrade hooks mark and conditionally restart the service through native systemd tooling. Static review found no explicit connectivity check or rollback. The separate enqueue-marked transaction hook remains to be reviewed. Root package checks found a local sshd configuration difference and journal group difference consistent with inspected tmpfiles policy; ACLs and independent integrity remain unverified. An initial non-root check could not read a protected executable; the root repeat did not report that executable discrepancy. An illustrative shell branch was inadvertently entered at the terminal and rejected; no successful restart was indicated. Only executable instructions should be presented as commands.

SSH was active and enabled with no observed unit drop-ins. Syntax validation was maintainer-confirmed; effective configuration reported wildcard IPv4/IPv6 listening, root and password authentication enabled, public-key authentication enabled, and systemd user database key lookup. An initial case-sensitive filter missed the reported settings; unfiltered inspection corrected this. A provider-associated unmanaged cloud-init drop-in enabled password authentication, and datasource policy was consistent with root/password access. Exact generation history, Match-specific policy, running daemon configuration, firewall protection and independent administrative access remain unresolved.

Cloud-init reported completion without listed errors, with provider datasource and execution records; timestamps were not reliable evidence of execution time. Six vendor scripts were statically assessed, with no execution or modification during inspection:

- Storage/bootloader: destructive disk preparation, RAID assembly and bootloader installation with insufficient target validation and error handling. Existing completion marker and historical log support prior provisioning; two bootloader installations reported completion with physical-volume warnings. Independent bootability and warning cause remain unresolved. Preserve the marker; do not rerun.
- Swap: existing 8 GiB swapfile, restrictive permissions, active swap and matching fstab entry; workload suitability and persistence unverified. Script can mark completion without establishing success.
- Networking: unmanaged immutable provider sysctl file; five of six queried settings matched. Interface router advertisement setting declared 2, runtime 0; no competing explicit assignment found in inspected locations. Active NetworkManager with manual IPv4 and automatic IPv6, dynamic global IPv6 address and RA-derived default route support legitimate userspace management, but exact writer, external connectivity and persistence remain unverified. Four available and eight total logical processors; four supported and configured combined channels. Script may request unsupported channel counts; historical command success and performance suitability unverified. Preserve current settings.
- Account: distribution-specific password modification targeted an account absent from current account lookup (exit 2 twice); not applicable to current state. Historical account existence unknown.
- SSH: conditional configuration rewrite and reload without explicit backup, validation or access verification. Provider-specific target and reboot marker absent; no explicit active ListenAddress found in inspected files. Effective wildcard listening is consistent with defaults, not proof of historical script execution.
- Reboot: conditional marker removal followed by immediate or scheduled reboot, without independent readiness checks; failure may be masked and marker consumed. Marker absent at inspection. No reboot authorised or performed.

No configuration remediation, package transaction, provisioning rerun or planned reboot occurred in this assessment. Independent recovery, hazardous boot customization remediation, SSH hardening, firewall assessment, remaining transaction hook review and post-reboot verification remain outstanding. Preserve private evidence and distinguish historical observations from current state.

### Marked-service transaction lifecycle assessment

Where systemd transaction hooks are present, inspect their effective ordering, triggers, invoked commands and installed documentation before authorising package changes. Adapt to the actual installed service manager and version. For systemd installations, `systemctl show sshd.service -p Markers -p ActiveState -p SubState -p NRestarts` is a read-only example; adapt the unit name. Do not invoke enqueue-marked or restart operations during inspection. Distinguish job completion, service activation and independent administrative reconnection. An empty marker property is a current observation, not proof of historical behavior; NRestarts counts automatic restarts, not all restart operations.

Reference execution at commit `5cc071f8acc720cfbdf8551d4ef729448211607c` (maintainer-reported, not independently verified): the previously outstanding enqueue-marked hook and invoked script were owned by systemd 262.2-1. The hook triggers on upgrades matching usr/lib/systemd/system/* and runs post-transaction, invoking systemd-hook enqueue-marked. Static review showed a systemd_live check followed by systemctl enqueue-marked without --no-block. Installed systemctl documentation states that marked start, stop, restart and reload jobs are enqueued, restart/reload markers do not start inactive units, unsupported reload can result in restart, and the command waits for jobs unless --no-block is used. When all relevant hooks trigger, the OpenSSH pre-transaction marking hook precedes the enqueue-marked hook, which precedes the explicit OpenSSH restart hook. Multiple restart requests are therefore possible; actual duplicate restarts are not established. SSH was active/running, Markers was empty and NRestarts was zero. No native defect was established. The previously outstanding passive hook review is complete for these inspected hooks; marker clearing, actual transaction behavior, remote reconnection, independent recovery and independent verification remain unresolved. No package transaction, service operation or configuration change was performed. Existing upgrade and reboot restrictions remain.

### Network configuration compatibility and initialization assessment

Assess the actual network management and filtering components on every existing Arch Linux installation. No particular network manager, firewall, provisioning provider or DHCP client is mandatory. Inspect package ownership, local package metadata, dependencies, installed version-specific documentation, merged configuration and current-boot journal warnings. Distinguish unsupported configuration with successful fallback from valid configuration and operational failure. Package availability does not establish support by another component. Keep raw logs, connection identifiers and addresses private.

For applicable NetworkManager installations, read-only examples include `NetworkManager --print-config`, `man NetworkManager.conf`, `pacman -Qi dhclient networkmanager` (adapt package names), and `journalctl -b -u NetworkManager.service --no-pager -o short-monotonic`. Inspect the ownership and contents of relevant configuration files, provisioning sources and package installation history. Text searches and timestamps do not establish authorship or exclude dynamic regeneration. Distinguish merged on-disk configuration from running behavior.

Compare persistent kernel networking assignments with runtime global, default and actual interface values; discover interface names locally. Interpret parameter-specific semantics, wildcard exclusions, file precedence and interface creation timing. Inspect applicable service ordering and boot journal warnings; successful unit completion does not prove every assignment succeeded. Do not apply sysctl settings during assessment. Preserve justified native defaults and avoid unnecessary overrides.

Where an unsupported DHCP override is confirmed and the installed documentation establishes a suitable native default, assess the complete merged configuration, other possible overrides, dependencies and regeneration risk. Before any authorised correction, establish independent recovery, working administrative access and a rollback plan. Preserve a verified private backup outside active configuration search paths, including metadata. Using a trusted editor, remove only the authorised unsupported directive (or move a dedicated override file outside active search paths if it contains no other required settings). Reinspect the merged configuration and compare against the original; stop and restore the verified backup if unexpected differences occur. Do not remove a referenced package merely because another component no longer supports it. Do not automatically reload, restart, reactivate interfaces or reboot. Activation, connectivity, DNS, administrative reconnection and persistence verification require separate review and authorisation. This conditional remediation has not been executed or independently verified.

Reference execution at commit `8d0a37b030b548fc7b0d2f465bd804f82c8c8f0a` (maintainer-reported, not independently verified): UFW 0.36.2-7 was enabled and active (exited), using iptables nf_tables compatibility for IPv4 and IPv6. Inspected runtime and persistent default policies agreed (input and forward drop, output accept); SSH TCP 22 was allowed for both families. UFW service and principal configuration ownership confirmed; package check reported 76 files, zero altered, six backup files with differences. All 15 UFW sysctl assignments matched global/default runtime values. Actual interface reverse path filtering was 2 versus global/default 1 (effective loose mode); systemd-owned 50-default.conf contains wildcard value 2 and global exclusion. IPv6 interface redirect setting was 1 versus global/default 0; exact writer unresolved. Inspected forwarding settings were zero. NetworkManager configuration search found no explicit matching interface assignments. Boot journal showed systemd-sysctl completion, UFW completion, then NetworkManager startup and successful IPv4/IPv6 activation. Initial provider-specific accept_ra assignment failed because the interface path was absent; later application and last writer remain unverified. NetworkManager 1.58.1-3 rejected unmanaged 00-dhcp-client.conf's dhcp=dhclient and selected internal. Installed documentation supports internal and dhcpcd, with internal preferred when unspecified. Merged configuration confirmed the unsupported override. Installed dhclient 4.4.3.P1-4 is required by cloud-init and must be preserved while that dependency remains. Targeted provisioning search found only a RHEL-specific comment, not a generation mechanism. File birth/modification timestamps followed NetworkManager and dhclient installation and preceded recorded cloud-init installation; image preparation is plausible, authorship unverified. No configuration change, package removal, service restart or reboot performed. Firewall assessment remains incomplete (persistent individual rules, initialization executable, legacy filtering, listening services and external protection); independent recovery, exact runtime writers, regeneration risk, post-change connectivity and independent verification remain unresolved.

### Firewall consistency and network service exposure assessment

Assess every existing Arch Linux installation using its actual filtering backend, management tools, network interfaces, resolver architecture and operational requirements. UFW, nftables, iptables, NetworkManager and systemd-resolved are not mandatory. Distinguish host filtering from external infrastructure controls and listening sockets from externally reachable services.

Use read-only inspection with sufficient authority. For an applicable UFW installation, inspect status, effective service units, package ownership and integrity metadata, initialization scripts and optional executable extensions without executing or sourcing them. Review persistent before, after and user rules for both address families, including chain ordering, default policies, stateful filtering, protocol exceptions, logging and rate limiting. Compare their semantics with the active ruleset, not packet counters. Examples include `ufw status verbose`, `nft list ruleset`, `iptables-save`, `ip6tables-save` and reading the six corresponding files under /etc/ufw. Adapt to the installed backend; do not directly modify compatibility-managed tables. Inspect available legacy table interfaces under /proc/net without loading modules; unavailable interfaces do not conclusively exclude coexistence. Record diagnostic statuses and distinguish unavailable facilities from failures.

Inspect initialization, stop and reload behavior, error handling, extension permissions and recovery implications. A successful service status or existence of a chain does not establish complete protection. Do not execute initialization scripts, flush rules, reload or restart filtering during assessment. Before any authorised change establish independent recovery, working administrative access, verified backups, a rollback plan and subsequent connectivity verification.

Inspect listening sockets with `ss -lntup` and assess each service against its operational purpose, binding, address family and applicable filtering. Where relevant, inspect `resolvectl status`, `systemd-analyze cat-config systemd/resolved.conf`, `systemctl --no-pager cat systemd-resolved.service`, ownership and target of /etc/resolv.conf, merged network manager configuration and the hosts entry in /etc/nsswitch.conf. Distinguish NSS resolution from applications reading resolv.conf directly. Assess discovery protocols, DNS dependencies and security settings without assuming a single required resolver or mandatory disablement. Preserve justified native configuration. Any reduction of unnecessary services or changes to SSH, filtering or resolver behavior require separate authorisation and functional verification. Keep raw addresses, rules and instance-specific evidence private.

Reference execution at commit `0121b991121fce3b156fd53febee84b898509691` (maintainer-reported, not independently verified): UFW initialization dispatcher and functions were statically reviewed. Package ownership of the functions and both optional extensions was confirmed; extensions were non-executable. The implementation loads rules in stages, applies default policies late, tolerates some errors and has no demonstrated overall rollback. Stop/reload can reset policies to accept and invoke extensions; no actual exposure or failure was demonstrated. All six persistent rule files were inspected and their observed semantics agreed with previously inspected runtime rules. IPv4 and IPv6 SSH TCP 22 allowances were unrestricted by source and did not invoke rate limiting; logging limits are not connection limits. Protocol exceptions included multicast discovery; IPv6 SSDP destination ff02::f matched runtime but intended functionality was unverified. Legacy proc table interfaces were unavailable, not conclusive proof of absence. Listening sockets belonged to SSH and systemd-resolved: wildcard SSH TCP 22, loopback DNS TCP/UDP 53, wildcard mDNS UDP 5353 and LLMNR TCP/UDP 5355. No HTTP/HTTPS listeners were observed. External reachability was not tested.

systemd-resolved was active with global and interface mDNS and LLMNR enabled, DNS over TLS disabled and DNSSEC reported no/unsupported. Its service unit contained native security restrictions and no visible overrides. The regular package-owned resolv.conf contained NetworkManager-generated DNS entries consistent with the configured primary resolver addresses. NSS hosts ordering used mymachines, resolve with [!UNAVAIL=return], files, myhostname and dns. Coexistence is not inherently defective; actual application dependencies and resolution paths were not tested. Conditional discovery reduction and SSH hardening are candidates for system.03, not universal requirements. No live configuration change, service restart, firewall reload or reboot was performed. External protection, legacy exclusion, functional dependencies, independent recovery, post-change connectivity, persistence and independent verification remain unresolved. The passive firewall and resolver review is concluded for the inspected scope, not a certification of protection or completion of system.02.

### Assessment conclusion and upgrade readiness (system.02)

Apply the assessment to every existing Arch Linux installation, adapting checks to actual infrastructure and operational requirements. Conclude the inspection phase when relevant conditions, hazards, evidence limitations and outstanding prerequisites have been recorded; do not confuse conclusion of inspection with successful remediation, upgrade readiness or independent verification. Preserve satisfied configurations and avoid repeating checks without a reason, while reassessing stale evidence before consequential changes.

For local package consistency, inspect the effective repository list with `pacman-conf --repo-list`, check the local database with `pacman -Dk`, inspect cached database timestamps (for example `stat -c '%n | Last modified: %y' /var/lib/pacman/sync/*.db`) and query cached upgrades with `pacman -Qu`, recording the exit status immediately. Adapt database paths to the actual configuration. Disabled repositories may retain cached files; their presence does not establish enablement. An empty upgrade query with status 1 and no diagnostic errors is consistent with no matching upgrades against the cached databases, not proof of upstream currency. Database modification timestamps do not prove when a successful refresh occurred. Where already available, an appropriate isolated update-checking utility such as checkupdates may assess upstream updates using a separate temporary database without refreshing the live sync database; review its installed documentation and record failures. Do not require pacman-contrib or install it solely for this assessment. Do not perform an isolated live database refresh followed by individual package installations.

Before an authorised consequential package transaction or boot-critical remediation, establish functional independent administrative access and an appropriate rescue/restoration path, independently accessible verified recovery data and a documented restoration and rollback plan. Adapt to physical, virtual or managed infrastructure; no provider, console product or storage service is mandatory. Verify alternative access without disrupting existing access where feasible. A listed console that cannot accept input is not verified recovery access. Defer troubleshooting if necessary and record the blocker rather than treating it as satisfied. Resolve identified boot-critical hazards through separately authorised, recoverable changes and appropriate validation; review upstream notices, current package information, proposed transaction effects and boot artifact protection before an authorised full upgrade. Verify resulting artifacts and service behavior, and separately authorise controlled reboot and persistence checks. No automatic upgrade, remediation or reboot is implied by concluding inspection.

Reference execution at commit `c8dd61a4bbfe164f3294ae8a425d8d6b917fa5e8` (maintainer-reported, not independently verified): checkupdates was not found and pacman-contrib was not installed. Cached core and extra database modification dates were 16 December 2026; cached disabled multilib and multilib-testing dates were 15 December 2026. Effective repositories were core and extra. pacman -Dk reported no database errors; pacman -Qu listed no upgrades and returned status 1. No upstream currency check, live database refresh or package transaction was performed. An independent remote console was available in the provider control panel but the maintainer could not enter commands; functional verification and troubleshooting were deferred. Rescue access, independent recovery data and restoration remain unverified. The previously identified hazardous boot-critical customization remains unresolved. The inspection phase is concluded for the reference scope; upgrade readiness is not established and system.02 implementation is not complete. Independent recovery, safe boot remediation, upstream currency, transaction protection, post-change connectivity and persistence, and independent reproducibility remain outstanding. Administrative privilege and SSH hardening assessments and changes remain subject to the applicable system.03 procedure and access prerequisites. No additional live configuration change or reboot occurred during this concluding assessment.

## Explicit human administrator authorization and sudo policy assessment (system.03)

Assess existing administrative access on every installation before changing authorization. Repository ownership does not confer administrative privileges. Select an instance-specific human administrator explicitly authorized for the intended scope. Do not automatically grant privileges to ordinary accounts, existing group members or autonomous agents. Preserve justified existing policy. Unrestricted sudo is appropriate only where explicitly authorized; passwordless access is not the default.

As the intended administrator, inspect identity, groups and sudo availability with `id`, `command -v sudo` and `pacman -Q sudo`. With existing root authority, keep a working root session open and inspect `visudo -c`, `sudo -l -U exampleuser`, `getent group wheel`, relevant sudoers rules and included files. Replace exampleuser with the selected local account. Assess existing group members and any other applicable authorization sources before enabling a group rule. Inspect relevant accounts with getent, id, passwd -S and sudo -l -U; a locked password does not exclude other authentication mechanisms. Keep instance-specific evidence private. If sudo is absent, do not install it through an isolated package refresh or bypass system.02 transaction prerequisites.

### Conditional individual authorization

If existing policy does not provide the authorized scope and a group rule would extend privileges to other accounts, prefer a separately scoped local rule. Review include ordering, ownership, permissions, effective policy and authentication requirements. Before modification obtain explicit authorization for the exact account and rule, preserve working root access, assess recovery and rollback, and verify that the intended administrator has a usable authentication method. Independent recovery remains a separate unresolved prerequisite where not established; do not change SSH access or close the working root session on that basis.

Where /etc/sudoers.d is an active, trusted include directory and the proposed filename is unused, an example individually scoped rule is:

```sudoers
exampleuser ALL=(ALL:ALL) ALL
```

Password-authenticated sudo remains the default example. Only with explicit human authorization for unrestricted passwordless access may the individual rule instead be `exampleuser ALL=(ALL:ALL) NOPASSWD: ALL`. This permits any process running under that identity to obtain root privileges without a password; it does not enforce human presence. Keep agent and ordinary application identities separate and unprivileged. A local password need not be established for this alternative. Substitute only the explicitly authorized local account. As root, confirm that /etc/sudoers.d/90-administrator does not exist (including symlinks), then use `visudo -f /etc/sudoers.d/90-administrator` to create the reviewed rule. If the default editor is unavailable, select an already installed trusted editor, for example `EDITOR=nano visudo -f /etc/sudoers.d/90-administrator` as root. Never overwrite an existing policy; stop and assess conflicts instead. Verify root ownership and mode 0440, run `visudo -c` for the complete policy, and inspect `sudo -l -U exampleuser` and effective privileges of other relevant accounts. If verification fails, stop and use the preserved root session to remove only the newly created file with explicit authorization, then repeat full policy validation. Do not modify the original sudoers file or group membership for this individual-rule approach.

From a separate authenticated session of the intended administrator, verify identity, invalidate cached sudo authentication with `sudo -k`, then run `sudo -v` and `sudo id -u`; expect successful authentication and UID 0. For the explicitly authorized passwordless alternative, invalidate cached credentials with `sudo -k` and verify `sudo -n id -u` returns 0 without prompting. Review effective policy and verify other accounts have not gained unintended privileges. Do not disclose passwords. Preserve root access until verification succeeds. Do not treat this test as independent recovery or authorization to change SSH, upgrade packages or reboot. This manual procedure is separate from the kernel settings in hardening.sh.

Reference assessment at commit `18f4e23293403bcffe367a796611fa240de839b1` (maintainer-reported, not independently verified): sudo 1.9.17.p2-7 was installed; the intended non-root administrator had no supplementary groups and no effective sudo privileges. Root authority was confirmed and /etc/sudoers parsed successfully. The wheel group already contained another local account with a locked password and no effective sudo privileges. Both unrestricted wheel examples were commented, and the active sudoers.d include directory was empty. Enabling wheel authorization would therefore extend privileges beyond the intended account. An individual password-authenticated unrestricted rule is proposed; no policy, account or membership changes have been performed. Authentication, effective authorization after implementation and independent recovery remain unverified.

### Staged SSH authentication and administrative access hardening (system.03)

Assess actual remote authentication, account home directories, authorized-key sources, configuration includes and Match contexts before changing passwords or SSH policy. Preserve existing provider and distribution configuration where appropriate. No SSH service, specific key algorithm, provider or local client operating system is mandatory for all installations. Where OpenSSH is used, generate a dedicated key on the human administrator's trusted client (for example ssh-keygen -t ed25519), protect the private key with a passphrase and keep it off the server. Do not overwrite existing identities. Authorize only the corresponding public key in the selected account's configured key source; for the conventional authorized_keys file, use the registered home directory, account ownership, directory mode 0700 and file mode 0600. Preserve existing authorized keys unless removal is explicitly authorized. Verify a separate public-key-only login with the actual client identity before changing authentication policy. Client aliases are optional and instance-local.

A locked account password must not be made usable without assessing whether remote password authentication would thereby become available. Inspect sshd -t and sshd -T -C with representative actual user, host, source address and other relevant connection attributes; use case-insensitive filtering where needed. Review include ordering, existing Match blocks, service invocation and effective policy for the intended administrator, root and other affected accounts. Preserve working root and administrator sessions. Distinguish staged establishment of additional administrative access from restriction of existing administrative access. Independent recovery is required before restricting existing administrative access, including disabling direct root access or globally disabling existing authentication methods. A narrowly scoped change to a newly established administrator account may proceed with independent recovery deferred only if existing administrative access is preserved, a separate public-key login is verified, a verified configuration backup and rollback plan are available, effective policy and scope are validated, and the human explicitly authorizes activation while accepting residual lockout risk. Keep existing sessions open and verify fresh connections after activation. Stop if any condition fails. A working session is not independent recovery. This exception does not waive recovery prerequisites for boot-critical remediation, package upgrades or other consequential changes.

Where an administrator already has verified public-key access but sudo is not yet established, a proposed conditional policy may disable password and keyboard-interactive authentication only for that account, leaving root and other accounts unchanged. For example, use the following block with the actual authorized local username substituted for exampleuser:

```sshconfig
Match User exampleuser
    PasswordAuthentication no
    KbdInteractiveAuthentication no
```

Place the block only at a reviewed location where Match scope and include processing are correct. Prefer a separate local configuration file when compatible with the actual include structure; do not assume that Match all restores global-only directive scope or that an early included Match block is safe. Validate a staged candidate with the complete configuration and actual include order before activation. Stop on syntax errors, changed unrelated effective settings or uncertain scope. Do not overwrite existing files; preserve verified originals outside active include paths where editing is necessary. Obtain separate human authorization for the exact change and activation, establish a verified configuration backup and rollback plan, verify complete syntax and effective policy for administrator and root, then use the actual service's supported reload mechanism only when the applicable recovery or narrowly scoped exception prerequisites above are met. Verify a fresh administrator public-key login and unchanged required root access; keep existing sessions open. If validation or reconnection fails, stop and restore only the authorized changes using the preserved access and reviewed rollback plan.

If password-authenticated sudo is selected, only after the account-specific remote password restriction is effective and verified should a local password be established. For explicitly authorized passwordless sudo, a locked local password may be retained. Verify sudo independently before considering global password authentication restrictions or disabling direct root access; those are separate decisions requiring assessment of all affected accounts, access and recovery. No automatic reload, restart or root access restriction is authorized by this procedure.

Reference assessment at commit `183242ff1fe8e0d459b039f738aafe0e0c6e531e` (maintainer-reported, not independently verified): the intended administrator initially had a locked password and no conventional authorized_keys file. A dedicated client key was generated, the administrator's .ssh directory and authorized_keys were established with correct ownership and modes 0700 and 0600, and a separate public-key-only login succeeded after selecting the actual private key filename. A local client alias was configured; its separate test was not reported. The existing root authorized_keys file was empty; external key lookup was configured. The main SSH configuration includes drop-ins at its beginning and explicitly permits root login. Existing drop-ins provide external key lookup, password authentication enabled, keyboard-interactive authentication disabled and native PAM defaults. Effective configuration for the inspected administrator context confirmed password and public-key authentication enabled. Account-specific password restriction is proposed, not implemented. Exact placement and scope validation, independent recovery, local password establishment and sudo authorization remain outstanding. No SSH policy change or reload has occurred.

### Reference candidate validation and staged access decision

Reference assessment at commit `7065a1e6bf3cec80ca405cf1acada7125f227b7d` (maintainer-reported, not independently verified): the proposed account-specific Match block was appended to a separate copy of the main SSH configuration, outside the active include paths. The syntax check produced no errors. The reported diff contained only the three intended lines. Effective authentication output for the administrator and root in the loopback test context preserved public-key authentication for both, disabled password authentication for the administrator and retained it for root; keyboard-interactive authentication remained disabled. An additional administrator test using the client source address reported the intended values. These tests do not establish all connection contexts, complete effective-policy equivalence, or live activation. The active configuration was not changed or reloaded. Before activation under the staged exception, verify the original backup, actual relevant connection contexts and unchanged unrelated effective settings, preserve working sessions, establish rollback and obtain explicit human acceptance of residual risk. Independent recovery remains deferred; no exception is granted for disabling existing root access, global authentication restrictions, package upgrades or boot-critical remediation.

### Reference administrative access implementation

Reference execution at commit `cdcf3e9fcc9d8322ccca5ef67f6a37463afbfa8f` (maintainer-reported, not independently verified): the original SSH configuration backup compared identical (exit status 0). Complete effective configuration comparisons in the tested client-source-address context showed only the intended administrator password-authentication change and no root differences. The human explicitly authorized activation and accepted residual lockout risk with independent recovery deferred. Fresh administrator and root SSH logins were reported successful; the active administrator policy reported public-key authentication enabled and password and keyboard-interactive authentication disabled. The human subsequently explicitly selected unrestricted passwordless individual sudo instead of the earlier password-authenticated proposal, without setting a local password. The default visudo editor was unavailable; an installed editor was selected. The new individual sudo rule was recognized, and an initial permissions error was corrected by setting root ownership and mode 0440. Complete sudoers syntax validation then reported both files parsed successfully. A separate administrator session reported `sudo -n id -u` returning 0. No wheel rule or group membership change was reported. A fresh password-status check, explicit cache invalidation before the functional sudo test, post-change effective sudo inspection of the other account, and independent recovery verification were not reported. This establishes the reported administrative access milestone, not completion of system.03 or independent verification. Existing root access is retained; no account removal, global SSH restriction, package upgrade or boot remediation is authorized by this milestone.

### Conditional removal of redundant infrastructure-provisioned accounts (system.03)

Assess universally; configure conditionally. Do not assume that any particular provider account, username, UID or GID exists or is redundant. Preserve accounts with legitimate operational purposes, including service and recovery identities. If no redundant account is identified, skip removal. Account removal is a manual procedure, not an automatic operation of hardening.sh.

Before removal, establish and verify alternative administrative access and explicitly authorize the exact local account and deletion scope. Inspect account identity, password status, effective authorization, primary and supplementary groups, running processes, home contents, configured authentication sources (including external key sources), scheduled jobs, service and application dependencies, subordinate ID allocations and provisioning lifecycle. Identify relevant mounted filesystems and inspect numeric UID and GID ownership on each applicable filesystem, including transient storage and subordinate-ID usage where relevant. Check whether other accounts depend on the group. Review configuration references without disclosing credentials or raw instance evidence; prefer filename-only searches. Distinguish active dependencies from historical records. Stop on unresolved operational dependencies or uncertain deletion scope. Review data retention, rollback and recovery requirements before irreversible deletion; do not remove required administrative or recovery access under the staged-access exception.

Where an account is confirmed redundant, its home contents are authorized for deletion, and applicable safeguards are satisfied, use the native account-management utility, for example `sudo userdel -r exampleuser`, substituting only the explicitly authorized local account. Do not force deletion of active accounts. Check command status and diagnostics; a missing mail spool does not by itself establish failure or success. Verify account and exclusive group absence, removal of supplementary membership and subordinate ID allocations, home absence, and residual numeric ownership on relevant filesystems. Remove a remaining exclusive group only after confirming no other dependencies and obtaining authorization. Preserve shared groups, native account database backups, shared packages and provisioning state. Do not reset or rerun provisioning, delete completion markers or edit cached vendor records merely to remove an account. Assess possible recreation on reprovisioning separately. Do not claim permanent prevention without evidence.

### Reference account removal and administrator verification

Reference execution at commit `8814e5d029b11a2f21ad3e450625b48b01456efa` (maintainer-reported, not independently verified): sudo cache invalidation followed by noninteractive UID verification returned 0; the other account had no sudo authorization. Contrary to the earlier intended locked-password state, the administrator password status was P. Its origin was not established. The password was locked using passwd -l and status L was reported. Subsequent administrator identity and cache-invalidated noninteractive sudo verification returned the expected identity and UID 0; whether that session was newly connected was not explicitly confirmed.

The redundant reference account linuxuser (UID and primary GID 1000) was identified in Vultr vendor provisioning records. Its password was locked, no running processes were reported, conventional authorized_keys was empty, and observed account/group-owned files on the root filesystem were confined to its home (standard shell files and an Ansible working directory). No other local account was reported using its primary group. Cloud-init reported done without errors and a users/groups completion marker existed. The human explicitly requested removal before publication. Native userdel -r reported a missing mail spool; exit status was not captured. Subsequent checks reported no account or primary group, an empty wheel membership list, no matching subordinate UID/GID entries, an absent home directory and no remaining numeric UID/GID ownership on the root filesystem. A post-removal search of /tmp, /run and /dev/shm with -xdev reported no matches; nested mounts were not comprehensively searched. External authentication, scheduled jobs and all external dependencies were not independently excluded. Shared groups, provisioning records and completion markers were retained; no provisioning reset was reported. Future recreation is possible. Independent recovery remains deferred, no independent restoration or reboot test was performed, and this result does not complete system.03. Do not publish sensitive vendor data or password hashes.

### Reference native kernel hardening execution (system.03)

Reference execution at commit `d10be922347682248212f63e9f898f3144e01c06` (maintainer-reported, not independently verified): the read-only hardening.sh inspection reported kernel.kptr_restrict=0, kernel.dmesg_restrict=1, kernel.yama.ptrace_scope=1 and kernel.kexec_load_disabled=0. The human explicitly authorized application by entering HARDEN. The script reported successful application and runtime verification of kernel.kptr_restrict=2, kernel.dmesg_restrict=1 and kernel.yama.ptrace_scope=1, and creation of /etc/sysctl.d/90-backlabel-hardening.conf. Subsequent inspection outside the script confirmed exactly the three intended assignments, root:root ownership and mode 0644. A separate sysctl query confirmed all three runtime values. Only kptr_restrict required a change from the inspected values; kexec_load_disabled was outside the authorized configuration and was not modified by the procedure. No additional package installation, service restart or reboot was reported.

This establishes the reported runtime implementation and configuration-file verification, not verified persistence or completion of all system.03 requirements. Configuration precedence, post-reboot persistence, rollback behavior, workload compatibility beyond the observed execution and independent reproducibility remain unverified. Independent recovery remains deferred; do not reboot or undertake blocked package or boot-critical changes merely to test persistence. The existing script and its explicit authorization mechanism remain unchanged.

### Reference system verification execution (system.04)

Reference execution at commit `171faa48161ce9f2f35b8556fd3da6a325e9683c` (maintainer-reported, not independently verified): the existing read-only verify.sh procedure was executed with root authority. Its reported summary was 14 passed, zero failed and 13 requiring review. Arch Linux detection, root authority, package database consistency, all three configured runtime kernel hardening parameters, running system state and time synchronization passed. The failed-unit listing reported zero loaded units. Of 19 processor vulnerability reports, six were classified as not affected and passed; 13 reported mitigations and retained the REVIEW classification. No explicitly unmitigated vulnerability was reported in this output. A reported mitigation is not proof of complete protection; retain review classification and distinguish local reports from current upstream assessment. No configuration changes were reported. The command exit status was not separately captured.

Successful execution with zero failed checks establishes only the reported scope of the verification script, not comprehensive system readiness. Package database consistency does not establish package currency or full package integrity. The running service state does not establish external service reachability or application health. Independent recovery, upstream package currency and transaction readiness, boot-critical RAID remediation, configuration precedence, post-reboot persistence, rollback and independent reproducibility remain unresolved. Do not treat this execution as authorization for upgrades, reboot, boot-critical changes or restriction of existing root access. The executable verification procedure remains unchanged.

### Native kernel security capabilities and module assessment (system.03)

Assess the actual running kernel, installed package, compiled capabilities, boot parameters and effective runtime policies separately. Preserve the native distribution kernel where suitable; neither a particular kernel variant nor every available restriction is mandatory. Inspect uname -r, the relevant installed kernel package, /proc/config.gz where available, /proc/cmdline, relevant sysctl values, active LSMs, lockdown and signature enforcement interfaces. Missing interfaces require interpretation, not automatic classification as disabled. Distinguish compiled support, default selection and effective enforcement; an active LSM does not establish an applied workload policy.

Inspect lsmod, kernel taint, foreign packages against available local synchronization databases, and resolve loaded module names using modinfo -n and pacman -Qo. Group reported signer metadata using modinfo -F signer. Assess errors and missing metadata individually. Local ownership, taint and signer names do not prove cryptographic authenticity, loaded-memory integrity or future compatibility. A zero module use count does not establish safe removal. Do not unload or blacklist modules automatically. Assess workload dependencies, including sandboxing, storage, network and firewall requirements. Disabling module loading or kexec, increasing lockdown and enabling runtime mandatory module signatures can impose restrictions that cannot ordinarily be reversed until reboot. Require explicit authorization, compatibility assessment and independent recovery before consequential restrictions; do not activate them merely to maximize hardening. Preserve existing valid settings and document deferred changes.

Reference assessment at commit `0def52550b97d4bd2de100de00c4ccac19c84554` (maintainer-reported): running 6.18.68-1-lts matches installed linux-lts 6.18.68-1; /proc/config.gz available. Compiled support includes KASLR, IBT, strong stack protection, VMAP stacks, strict kernel/module RWX, slab freelist randomization and hardening, FORTIFY, hardened usercopy and processor mitigations. Allocation initialization and hardened usercopy default on; free initialization and forced module signatures not enabled by default; page table checking and GCC plugins not compiled in. Default LSM selection landlock,lockdown,yama,integrity,bpf; active listing capability,landlock,lockdown,yama,bpf. Lockdown none, signature enforcement N, mmap_min_addr 65536. Runtime kexec_load_disabled=0, modules_disabled=0, unprivileged_bpf_disabled=2, perf_event_paranoid=2, unprivileged_userns_clone=1, randomize_va_space=2; existing hardening values 2/1/1 retained. Kernel taint 0, no foreign packages reported, 103 resolved module files owned by linux-lts 6.18.68-1 and 103 reported signer labels Build time autogenerated kernel key. No ownership exceptions reported. No new configuration changes; retain current policies and defer additional irreversible restrictions. Cryptographic validation, future module compatibility, comprehensive workload enforcement, independent recovery and post-reboot behavior remain unverified.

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
