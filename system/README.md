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

Preserve administrative access and recovery capabilities throughout implementation.

All consequential changes require human authorisation.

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
