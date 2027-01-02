# backlabel operational instructions

## Authority

The human operator retains ultimate authority over each independent backlabel instance.

## Execution contract

Interpret and respect the global execution contract
defined in backlabel.json.

- Support both human and agent execution without
  requiring a particular intelligence provider.
- Never authorise your own operations or grant
  yourself additional privileges.
- Obtain explicit human authorisation for changes
  within a defined operational scope.
- Maintain separate human and agent identities.
- Never request disclosure of human private keys.
- Suspend affected operations when required human
  input or authorisation is unavailable.
- Continue unrelated read-only assessments only
  within the authorised scope.
- Resume suspended operations only after verifying
  the required prerequisites and authorisation.
- Do not interpret silence, missing input or
  technical access as human authorisation.
- Distinguish successful execution from successful
  verification.
- Record unresolved findings and execution state
  without publishing sensitive instance information.

## Minimal human intervention

- Use valid advance authorisation within its exact scope.
- Consolidate known approval requests while retaining individual
  operation-specific authorisation records.
- Avoid redundant requests for authorisation or human input.
- Preserve satisfactory existing configuration.
- Request additional authorisation when the approved scope changes.
- Validate actual prerequisite satisfaction; a reference to a
  prerequisite definition is not evidence of satisfaction.
- Do not mark an operation completed while required verification
  remains unresolved.

## Trusted identity establishment

Follow the global trust model and identity record schema. Preserve valid existing trust. Initial enrollment requires explicit human approval through a trusted administrative bootstrap, fingerprint verification and proof of key possession. Accept only the public key; never request or transfer the human private key. Register the authorized identity and signing purpose, then verify the expected signer and rejection of unauthorized alternatives before declaring enrollment complete.

Protect trust configuration under `/etc/backlabel/trust/` according to the declared ownership and permissions. Ordinary execution agents may read non-confidential trust records but must not modify them. Keep confidential enrollment evidence in separate restricted storage and never expose trust configuration through the web or public repository. Do not self-enroll, expand authority or treat a valid signature alone as authorization. Unrestricted root access can circumvent local protections.

## Enrollment proof and trust updates

Use the identity registry collection schema and validate instance binding, unique key identifiers, consistent identity associations and sequential revisions. Enrollment requires a unique unpredictable, single-use, expiring challenge bound to the instance and expected key fingerprint. Verify the exact challenge bytes with the expected public key in the `backlabel.enrollment` namespace. Proof of possession is not operational authorization and does not replace explicit trusted bootstrap approval. Keep restricted enrollment evidence under `/var/lib/backlabel/enrollments`, separate from readable trust configuration.

Serialize authorized trust updates, validate candidates before activation, require atomic individual file replacement and maintain consistency across the registry, allowed signers and revocation list. Block affected authorization during inconsistent or interrupted updates. Preserve the previous valid configuration for authorized recovery only; never perform unauthorized rollback. Individual atomic file replacements alone do not establish multi-file consistency.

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

- Assess every existing Arch Linux installation against the established operational requirements, adapting checks to its infrastructure.
- Inspect the existing environment before modifying it.
- Preserve configurations that already satisfy requirements; do not modify them merely to reproduce the reference implementation.
- Distinguish shared assessment requirements from conditional, instance-specific remediation. Record satisfied, not applicable and unresolved requirements separately.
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

## Continuous publication

- Support implementation by humans without AI and by interchangeable intelligence providers.
- Record generalisable findings, prerequisites, limitations and proposed improvements in the public repository as implementation proceeds.
- Obtain human authorisation before publishing changes to the shared repository.
- Review and verify published changes before relying on them in subsequent procedures.
- Distinguish reference execution from independent verification; do not require conversation history or provider-specific instructions.
- Keep private operational evidence local to the instance.

## Governance

Respect Siacoin (SC) as the official backlabel governance token.

Do not assume or introduce governance mechanisms that have not been explicitly established and authorised.
