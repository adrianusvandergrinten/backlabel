# Milestone 06 — prospective deployment and operating contract

**Not an authorization to deploy.** Perform the consolidated non-root reference procedure in README.md first. The following is for the separately authorized human administrator only. Do not execute privileged code from an agent-writable checkout or grant privileges as part of reference verification.

## 1. Assess, stage and review

Assess existing Arch configuration, available native utilities, effective schema validation, system clock synchronization, independent administrative recovery, filesystem ACLs/mounts, current sudo policy and all existing backlabel paths. Preserve existing satisfactory configuration. Do not install packages automatically or restart services. Do not proceed with unresolved independent recovery, inconsistent existing trust, unsecured system Python site packages or writable ancestors of any protected path. The agent account must have no other escalation path (sudo groups/rules, writable system units, service credentials, root-writable inputs, etc.).

Review the exact commit and Git tree through a trusted human-controlled checkout. Build an inert stage from committed objects using `bash operational/stage.sh REVIEWED_COMMIT /var/tmp/NEW_PRIVATE_DIRECTORY`. The stage requires a clean checkout, an exact full commit and a fresh destination below /tmp or /var/tmp. Inspect the manifest and independently compare **every** staged file against the reviewed Git object using a trusted root-controlled checkout: for each manifest path, compare its SHA-256 with that of `git cat-file blob REVIEWED_COMMIT:PATH`. Verify exact file set and commit. Never trust a checksum supplied solely by the agent. Do not use an agent-owned stage for direct privileged execution; make a separate administrator-controlled copy and recheck all bytes there. Use the installed native `/usr/bin/python3` and trusted system-installed jsonschema/referencing packages; no user site, environment imports or virtualenv.

After explicit deployment approval only, create a root-owned 0755 release directory and the fixed subdirectories with 0755, copy the exact staged files (all 0644 except admin.py/broker.py 0755), and place at `/usr/local/lib/backlabel`. Use a new root-owned staging directory on the same filesystem and rename only after verifying ownership, hashes, expected file set and absence of symlinks, hardlinks, writable ancestors or unsafe ACLs. If that path already exists, stop; no unreviewed overwrite. No extra files, bytecode caches or symlinks are permitted. Ensure `installation.json` records the exact reviewed commit and SHA-256 manifest; the installed launcher rechecks these before importing application code.

Create only missing, explicitly authorized root:root private state/trust directories with the exact modes in README.md. Check existing paths before making changes; in particular, do not overwrite or reset existing registry, instance, policy, KRL, lock, replay records or historical evidence. Do not publish, sync to Git or serve these paths via Jekyll. Keep the sudo rule absent until bootstrap and rejection tests have been reviewed.

## 2. Administrative interface and initial enrollment

The installed admin command is **human administrator only**: `/usr/local/lib/backlabel/operational/admin.py`. Never grant this command, arbitrary Python, Bash, gate.py, inspection.py or general sudo authority to the execution account.

The command accepts one bounded UTF-8 JSON object on stdin, closes input at EOF, and returns a small JSON result or a rejection. Base64 (standard RFC 4648, no line breaks) transports exact record/signature bytes; it is not encryption. Supply requests via protected local files or trusted channels, not a public shell transcript. Private keys never leave their respective human/executor/verifier controlled clients. Generate dedicated Ed25519 signing keys independently and compare actual local fingerprints over a trusted channel. Require a distinct human authorizer, distinct designated executor and distinct verifier; not merely three keys controlled by the executor. The executor UID must identify a designated non-root account after independent account and privilege assessment.

All IDs are canonical lower-case UUIDs. Timestamps use the repository's RFC 3339 subset, e.g. UTC seconds or up to six fractional digits with an explicit known offset. The admin tool checks the locally synchronized clock. Create an instance record conforming to schemas/instance.schema.json (including reviewed Git commit), and policy with **exactly** instance_id, repository_commit, executor_identity, executor_uid (integer), script_sha256 (manifest digest of system/inspect.sh). On any existing installation, verify existing trust first; a partial/incompatible layout blocks this initial profile rather than overwriting it.

For each key, send a `challenge` action with instance_id and canonical two-field public_key (no comment). The result is a nonce, instance_id, key_fingerprint and expires_at. Encode exact challenge bytes using sorted compact ASCII JSON and a final LF (same as identity/enrollment.py encode). The key holder signs the exact bytes within five minutes:

```bash
ssh-keygen -Y sign -f /path/to/holder-signing-key -n backlabel.enrollment challenge.json
```

Transfer challenge and detached signature only. The admin verifies proof with the expected public key. Construct a schema-conforming registry with revision 1, each key active and its correct purpose, enrollment_evidence containing only `{"challenge_sha256":"<hex SHA256 of exact challenge bytes>"}`. Keep actual proof private. Create the exact trust transaction JSON with fields:

- transaction_id (new UUID), instance (full instance object), policy (full policy object), registry (full registry object)
- authorizer_identity (null only for initial administrative bootstrap; an enrolled human UUID for updates)
- issued_at and expires_at (maximum five minute lifetime).

The human must review the exact transaction, fingerprints, identities and purpose, preserve valid trust, then approve through trusted local administration. The confirmation text is exactly `APPROVE TRANSACTION_UUID SHA256_OF_EXACT_TRANSACTION_BYTES`. For bootstrap the detached authority signature is empty (base64 empty string); the independent human administrative approval is the root trust anchor and challenge proof does not substitute for it. For subsequent updates, the current active human authorization key signs the exact transaction bytes in the `backlabel.authorization` namespace, and explicit local administrator confirmation is still required.

Submit the JSON action `trust` with these exact fields: action, payload (base64 transaction), signature (base64 detached authority signature or empty), confirmation (as above), proofs (object mapping each newly enrolled key_id to an object with the original challenge JSON object and base64 signature). For an update use the next sequential registry revision, preserve previous key records unchanged except one-way status transitions active → retired/revoked or retired → revoked, and supply proofs for new keys only. Human-approved replacement of the designated executor and UID requires adjusting the guarded sudo rule separately; remove old delegation first. The transaction preserves KRL revocations, denies revoked-key activation and refuses loss of the independent authority/verifier path. An instance or repository migration is outside this initial profile. If all human authorization keys are lost, suspend; do not self-enroll, edit trust or silently restore an older revision.

Verify trust files, fingerprints, KRL, registry and actual permissions independently; verify the expected human and verifier signatures, wrong keys and namespaces reject. Record the administrative approval and private evidence locally. Ensure satisfactory independent recovery before delegation.

## 3. Fixed broker invocation

Only after a distinct authorization to grant the specific privilege and independently assessing the entire sudo policy, an administrator may use a narrowly scoped rule with an **exact** designated username and no command arguments. Example syntax for review, not a configuration to install now:

```sudoers
# Replace exampleexecutor only after account/UID verification.
Defaults!/usr/local/lib/backlabel/operational/broker.py env_reset
exampleexecutor ALL=(root) NOPASSWD: NOSETENV: /usr/local/lib/backlabel/operational/broker.py ""
```

Review `visudo` syntax and effective policy; use an authorized, reversible, individually scoped change only. Preserve existing independent root access. Never delegate a Python interpreter, arbitrary command/arguments, modified environment, admin.py or any checkout. The root-owned broker uses the trusted sudo-provided SUDO_UID, not a client UID field, and checks its match to the currently protected policy under the gate lock. The execution key and human approval signatures remain mandatory even with technical sudo access. Environment reset, NOSETENV, exact no-argument rule and absence of all alternate escalation paths are prerequisites, not capabilities supplied by the code.

Compute canonical parameter bytes by encoding this object as sorted compact ASCII JSON with final LF: all five policy fields plus procedure_id `system.01` and operation `inspect`. Use `sha256:` followed by lowercase SHA-256 hex as parameters_digest. The human creates the schema-conforming authorization record with fresh authorization/execution UUIDs, fixed scope `read_only_system_inspection`, exact policy binding, decision `approved`, a current limited validity window and evidence. Sign exact bytes client-side:

```bash
ssh-keygen -Y sign -f /path/to/human-key -n backlabel.authorization approval.json
```

Transfer only approval and detached signature to the designated executor. The executor countersigns the **same bytes** using its distinct key in the execution namespace (use a separate copy of the exact approval bytes to avoid overwriting the human's .sig file):

```bash
ssh-keygen -Y sign -f /path/to/executor-key -n backlabel.execution approval-copy.json
```

Build a JSON envelope with action `execute`, payload (base64 approval.json), signature (base64 human signature), executor_signature (base64 executor signature). Submit to the fixed, no-argument broker via the specifically approved command only:

```bash
sudo -n /usr/local/lib/backlabel/operational/broker.py < request.json
```

The broker returns only execution_id and state. No generic command, caller-selected path or inspection output is accepted or returned. Execution failure is separate from verification. Do not retry using the same authorization or execution identifier.

## 4. Independent evidence and verification

The administrator reviews private execution record in executions/execution-UUID, approval/signature in authorizations, and evidence-UUID, stdout-UUID, stderr-UUID, context-UUID, registry-UUID, krl-UUID and executor-signature-UUID in the operational journal. The corresponding records have no filename extension; original exact signed bytes are retained. The administrator provides the necessary evidence by an individually authorized private channel to the independent verifier (not by granting the executor arbitrary root file access). The expected verifier independently checks that the actual read-only inspection was complete and the intended operation, instance, commit, script, approval, outputs and context match. Review every diagnostic, missing command, warning and unresolved finding; system.01 may report individual inspection issues despite exit 0. Do not treat system readiness, package upgrade readiness or implementation completion as established by inspection.

Construct a schema-compliant verification record with fresh verification_id, matching instance/execution/procedure/operation/commit, the distinct enrolled verifier_identity, verified_at after the retained output and verifying transition, outcome and unresolved_findings. Its conditions array contains exactly one `inspection_evidence_reviewed` condition with the same outcome, and evidence object with sha256 = hash of the exact canonical evidence-UUID bytes (no prefix). Mark passed only if no required finding is unresolved. Pending or failed reviews require explicit unresolved findings. Sign exact bytes with the independent verifier key in namespace `backlabel.verification`. Submit `verify` with base64 payload and signature via the fixed broker or trusted administrator interface, not a private key. A valid passed verification advances verifying → completed, while failed/pending records advance to failed/blocked. The original signed approval is independently rechecked against the archived execution trust, the verifier against current trust. Authorized executor replacement does not erase historical evidence; verification independence is enforced against original and current executor.

To revoke an unused approval, a current human authority signs a schema-compatible authorization record with the same identifier and binding, decision `revoked`, current time window and namespace authorization. Administrator submits `revoke` with base64 payload and signature. This creates a durable rejection marker; it cannot undo historical dispatch.

## 5. Separate post-deployment checks and recovery

After independently authorized deployment, test in a disposable Arch reference environment before permanent privilege activation. Independently check all owner/group/mode/ACL and path restrictions, trusted Python imports, installed manifest comparison, sudo effective no-argument/NOSETENV rule, designated UID and absence of other privileges. From the executor account confirm inability to write configuration, state, lock, installed code or any parent; inability to invoke admin.py, gate.py, arbitrary commands, argument variations and alternate environment/Python paths with sudo; inability to inspect another user's keys or private evidence. Verify denial of unsigned, wrong-namespace, wrong-key, expired, revoked, altered, replayed and misbound requests. Separately approve one fixed inspection, observe verifying (not completed), use independent review, then observe completed. Exercise a failed review and replay rejection with disposable operations. Do not expose private evidence in published results.

If a pending marker remains, do not remove it or edit state manually. Revoke/suspend delegation as necessary and keep independent administrative access. Inspect the marker and retained artifacts privately, assess any remaining inspection processes and actual effects before recovery; do not assume a crash meant nothing ran. The administrator must review exact previous and staged trust files and request/signature/proof evidence. For an interrupted trust transaction with intact protected staged bytes, `recover-trust` takes confirmation `RECOVER TRANSACTION_UUID` and rolls forward only the already-approved candidate; no arbitrary rollback. For an interrupted execution, verification or approval revocation, `recover-execution` takes confirmation `ABANDON EXECUTION_UUID SHA256_OF_EXACT_PENDING_BYTES`; it permanently reserves affected IDs and blocks nonterminal operation records, without dispatch retry or granting completion. If a valid completed record was already durably written before journal clearing, independent review of its retained signed evidence is required before preserving it. A damaged marker/stage, lost authority, storage failure, clock regression or an unsafe layout blocks automatic recovery. Keep artifacts and obtain separate human authorization for a reviewed recovery plan; never restore an earlier trust/state snapshot in isolation, as doing so can reinstate revoked keys or consumed approvals. Removing delegation and preserving private records is the safe deactivation default. Real power-loss and disaster-restoration durability remains unverified.

No part of this document authorizes live changes by itself.
