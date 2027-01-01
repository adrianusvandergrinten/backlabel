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

## Development status

This module is under active development. Individual procedures are reviewed and verified separately.
