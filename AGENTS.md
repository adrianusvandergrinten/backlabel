# backlabel operational instructions

## Authority

The human operator retains ultimate authority over each independent backlabel instance.

## Foundation

Refer to README.md and backlabel.json for the definition, architecture and governance of backlabel.

## Implementation principles

- Use native Arch Linux facilities.
- Respect Jekyll as the machine-readable application layer.
- Minimise dependencies and system complexity.
- Maintain separation between administration, development and production.
- Use native Bash for executable procedures.
- Maintain machine-readable configuration knowledge in JSON.
- Do not require containerisation or orchestration platforms.
- Do not require a particular hosting provider or LLM.
- Do not require access to backlabel.me.

## Operational procedures

- Inspect the existing environment before modifying it.
- Identify prerequisites and instance-specific parameters.
- Present intended changes and obtain human authorisation.
- Preserve existing configurations where appropriate.
- Execute only authorised operations.
- Independently verify the resulting state.
- Document failures, limitations and unresolved findings.
- Provide recovery procedures for consequential changes.

## Security

- Maintain independent cryptographic identities.
- Apply least privilege.
- Protect credentials and private keys.
- Do not publish instance-specific configuration or sensitive operational evidence.
- Preserve administrative access and independent recovery capabilities.
- Do not grant autonomous authority over governance or financial transactions.

## Reusability

Every procedure must be understandable without access to previous conversations, private worksheets or the original backlabel infrastructure.

Distinguish proposed, reviewed, implemented and verified procedures.

Do not represent untested procedures as verified.

Use published backlabel procedures when implementing backlabel itself.

## Governance

Respect Siacoin (SC) as the official backlabel governance token.

Do not assume or introduce governance mechanisms that have not been explicitly established and authorised.
