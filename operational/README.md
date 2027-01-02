# Operational execution — milestone 06

## Status and scope

The implementation candidate supports **only `system.01 / inspect`**, the fixed read-only Arch Linux inspection. It includes a protected broker, a distinct administrative interface, enrollment and trust transactions, schema-conforming execution records, authorization/replay enforcement, bounded evidence capture and independent signed verification. No package, hardening, service, network configuration, governance, financial or production operation is dispatched.

Development and publication do not authorize deployment. **Do not install, grant sudo access, enroll permanent keys or run live inspection on the reference instance until separately authorized by the human operator.** The privileged entrypoints refuse checkout execution, and the historical `run_candidate` / `complete_candidate` interfaces remain disabled. Neither `gate.py` nor `inspection.py` may be delegated.

### Consolidated reference verification (non-root)

Review the published commit and check out that exact commit in the ordinary repository owner's clean checkout. Run one command, substituting the reviewed full 40-character commit:

```bash
bash operational/reference.sh REVIEWED_COMMIT
```

This checks installed identity capabilities, executes the six native signing checks, all identity and operational tests, and stages the committed files in a disposable directory. It uses disposable Ed25519 keys and simulated operation results. No real privileged inspection is dispatched; no permanent trust, privilege, system configuration or package is modified. Exit 0 means the isolated reference suite passed. Nonzero means failure or an unmet capability; assess rather than installing dependencies automatically. Report the aggregate output and exit status, not keys or instance-specific evidence. Run from a non-root session; there is no need to change to root.

The previous candidate at 02f5a46fc3faaba58cb7c074e81e9d4c26936abc connected internal orchestration but had not been functionally tested. The earlier reference results in identity/README.md remain historical and are not evidence of this revision's operation. The development suite uses real OpenSSH signatures, KRLs, filesystem writes, fsync, locks, schemas and interruption injection; it substitutes UID/GID, protected directories, clock/Arch prerequisites and actual inspection output. It tests failure conditions without deploying a root broker. The suite cannot verify a live privilege boundary, native Arch host behavior, hardware power-loss durability or actual independent recovery. Development verification: 161 isolated tests passed (114 identity, 15 dispatch/gate, 26 operational integration/boundary, six native cryptographic). The development host is Debian, and its separate capability inspection was blocked by missing uuidgen; no package was installed. This is not reference Arch verification.

**Reference result:** The human operator reported the full consolidated PASS result on the Arch Linux reference installation at reviewed implementation commit `f983bb489c1aafa7201704f671d6ccaaabb220af`. All host capability checks passed (including uuidgen), all 161 isolated tests passed (114 identity, 15 dispatch/gate, 26 operational integration/boundary, six native cryptographic), and inert release staging passed. The reported negative signature diagnostics are expected successful rejection tests. The final consolidated PASS was reported; a separate shell exit status was not printed. The evidence is assessed human-reported terminal output, not a live privileged inspection or third-party audit.

The result is recorded in [procedure.json](procedure.json). No raw instance-specific output, key fingerprints, hostnames, usernames or temporary paths are published. This evidence-only update leaves all staged implementation files byte-for-byte unchanged. The reviewed implementation commit above remains the pinned candidate for any separately authorized deployment. The runtime contract in backlabel.json is intentionally preserved; procedure.json records the subsequent reference result. Permanent deployment and operational execution remain unauthorized.

## Protected operational model

- The policy fixes instance, reviewed full commit, executor identity and non-root local UID, and SHA-256 of the fixed installed inspection script. The executor may be a human or agent with a dedicated execution-purpose key; authorizer must be an independently enrolled human. A verifier uses a distinct verification-purpose identity, separate from both executor and authorizer. Review actual control of the identities as well as their UUIDs.
- Authorization remains one exact schema-conforming record signed by the human using `backlabel.authorization`. A separate executor countersignature of those same exact bytes in `backlabel.execution` proves executor key possession. The canonical parameter bytes include the complete fixed policy and operation; neither caller nor agent selects paths, environment or shell commands.
- Under a single root-owned nonblocking exclusive file lock, trust and policy are loaded, signatures and revocation checked, actual prerequisites assessed (Arch, synchronized clock, effective schema formats and pinned inspection script), and the authorization and execution UUIDs durably consumed before launch. The larger system package/upgrade and recovery readiness remains separate; the inspection does not explicitly test connectivity and is not contingent on upgrade readiness. Synchronized time reported by timedatectl is an initial fail-closed clock profile, not a proof of absolute UTC accuracy.
- The broker uses the exact digest-checked Bash bytes with a fixed interpreter, sanitized environment, working directory, no arguments and no caller paths. Both stdout and stderr are capped at 1 MiB each; the process group is killed on overflow or a 120-second deadline. Nonzero status, spawn failure, overflow and timeout cannot become successful inspection evidence. An OS process stuck in uninterruptible I/O or orphaned after forced broker termination requires administrative assessment.
- The schema-compatible execution follows pending → assessing → authorized → executing → verifying or failed. The private evidence includes exact signed approval, executor countersignature, trust snapshot, context, stdout/stderr and digest-bound result. Exit zero is not completed. A distinct authorized verifier reviews **all** results independently and signs a verification record in `backlabel.verification`. A failed/pending review is retained as failed/blocked; only a passed review with no unresolved findings and correct binding can complete. The signature authenticates the verifier's statement, not its factual truth.
- Approval revocation is a separately signed `decision: revoked` authorization record, bound to the policy and ID. It blocks any subsequent consumption; it does not erase historical evidence. Trust changes and revocations serialize with dispatch. No automatic retry or rollback is supported. A fresh approved operation must use new identifiers after reassessment.

### Protected paths

All paths are fixed and root:root. An agent must have no write permission or ACL that bypasses these restrictions.

| Path | Mode / purpose |
| --- | --- |
| `/usr/local/lib/backlabel` | 0755, independently verified immutable-to-agent release tree; installation.json binds commit and every installed byte |
| `/etc/backlabel`, `/etc/backlabel/trust` | 0755, nonconfidential local trust configuration |
| `/etc/backlabel/trust/{identities.json,allowed_signers,revoked_keys,operational-policy.json}` | 0644, protected and not web-served |
| `/etc/backlabel/trust/pending-update` | 0600, exists only during trust transaction/recovery |
| `/var/lib/backlabel` | 0700, private instance state |
| `/var/lib/backlabel/instance.json` | 0600, instance schema |
| `/var/lib/backlabel/{executions,authorizations,verifications,enrollments,operational}` | 0700 each; all records 0600 |

The declared registry is authoritative; allowed_signers must match all active human authorization keys exactly. Execution and verification use a single expected registry key snapshot for their respective namespaces. The native KRL is parsed and queried against every registered key. Registry updates preserve all historic entries and existing KRL revocations, require sequential revision, prevent key reactivation and ensure distinct active authority and verifier remain. Enrollment evidence is restricted to the enrollment store; readable entries contain only a challenge digest reference. The trust transaction stages candidate and previous bytes, retains signed administrative evidence, holds the same lock as the broker, and writes a durable pending marker before replacing each file. Prior valid bytes are retained for controlled assessment, not automatically restored.

## Future deployment procedure (not authorized by publication)

See [deployment.md](deployment.md) for staging, administrative bootstrap, invocation formats, privilege-boundary verification and recovery. No installer is authorized to modify the live instance automatically. The staging script merely copies committed Git blobs into a temporary inert candidate and produces a digest manifest.

Outstanding before permanent activation: review the successful isolated Arch reference result and the deployment conditions, explicitly authorize permanent deployment, test recovery access, and verify the actual installed privilege separation and filesystem/ACL policy. Installed root ownership, real sudo boundary, live Arch inspection and power-loss recovery remain unverified. The candidate supports initial enrollment and signed sequential trust updates within the pinned instance/repository version, including executor replacement and rotation/revocation. Migration of an existing different trust layout or repository revision, loss of all human authority, and full disaster recovery require separately reviewed recovery procedures; do not overwrite existing satisfactory trust.
