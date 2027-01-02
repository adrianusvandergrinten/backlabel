# backlabel identity

This module separates identity assessment, isolated tests and structural validation from permanent trust establishment. Review the repository revision before executing. Run as a non-root user from the repository root:

```bash
bash identity/inspect.sh
bash identity/test.sh
python3 -B identity/validate.py instance /path/to/instance.json
```

The test operation requires human authorization for disposable temporary artifacts. It creates two disposable unencrypted keys in a private temporary directory and removes that directory on normal exit. Abrupt termination may leave disposable artifacts. No production trust or permanent key is used. Do not run with sudo.

The validator supports instance, execution, authorization, verification, identity and identity-registry records. It uses Draft 2020-12, local schema references and UUID/date-time format checking, rejects duplicate JSON members and non-standard constants, and does not print record contents. Exit 0 means structural conformance only; nonzero means failure. Semantic bindings, signature checks, authorization, revocation, replay protection and trust transactions are not implemented by this validator.

## Reference capability assessment

Human-reported terminal output confirms Bash 5.3.20, jq 1.8.2, Python 3.14.10, OpenSSL 4.1.1, flock and uuidgen 2.42.4, sha256sum 9.12, and successful jsonschema import. OpenSSH 10.6p2 was previously assessed. No packages were installed. Exact jsonschema version and new module functional execution remain unverified. Missing capabilities require assessment, not automatic installation.

Permanent bootstrap and independent trust verification are not implemented. Do not create live trust configuration using these scripts.

## Conditional RFC 3339 validation dependency

Effective UUID and RFC 3339 date-time format validation is mandatory. Preserve existing satisfactory capabilities. An installed jsonschema library alone does not establish effective format checking. The inspection tests acceptance of valid examples and rejection of invalid examples for both formats.

On the reference installation, all ten assessed executables were available and jsonschema 4.26.0 imported successfully. The original inspection failed with an assertion error. A separate FormatChecker test rejected an invalid UUID but accepted an invalid date-time. The packages python-rfc3339-validator and python-six were both absent according to pacman -Q. The cached extra repository database listed python-rfc3339-validator 0.1.4-8 (architecture any), declaring python-six as a dependency. This is consistent with a missing optional format validation dependency; remediation has not been tested. Current upstream availability and transaction compatibility remain unverified.

If date-time validation is ineffective, assess the existing implementation and compatible dependencies. On Arch Linux, python-rfc3339-validator and its declared dependencies are candidates, not unconditional installation requirements. Any package transaction requires explicit human authorization and satisfaction of the applicable system.02 package transaction prerequisites, including recovery and boot-critical safety requirements. Do not refresh repositories or install packages automatically. After authorized remediation, rerun the identity inspection and verify both format checks pass. Missing effective validation blocks structural validation and permanent enrollment; separately authorized isolated cryptographic testing may continue. No package installation or system configuration change was performed during this assessment.

## Reference functional verification

At repository revision `66d96da8196e0ecafdd275f8028f50b7d4bc45ce`, the revised identity inspection reported all ten executables available, jsonschema 4.26.0, PASS for UUID format validation, FAIL for date-time format validation, and exit status 1. This verifies the observed failure-reporting behavior, not satisfaction of all environment prerequisites.

The isolated cryptographic test script returned exit status 0 with six PASS results: valid signature, altered record, wrong namespace, unauthorized principal, distinct untrusted key and revoked key. The positive test expected status 0; each negative test expected status 255. OpenSSH diagnostics about incorrect signatures, namespace mismatch and inability to verify signatures are expected rejection evidence in these negative tests, not failures of the test suite. The script retains native diagnostics for transparency.

Evidence is human-reported terminal output from the reference installation. Independent reproduction and separate confirmation of temporary artifact cleanup remain outstanding. These results do not establish operational authorization enforcement, structural or semantic record validation, or permanent identity enrollment. Ineffective RFC 3339 validation remains a blocker for affected operations; system.02 package transaction restrictions remain applicable. No permanent keys, package installation or live trust configuration changes were reported.

## Synthetic structural validation tests

From the repository root, as a non-root user, after authorization for temporary synthetic artifacts:

```bash
python3 -B identity/test_validation.py
```

The suite generates synthetic records for all six schemas and invokes the published validator. It checks valid records, missing required fields, unexpected fields, invalid UUIDs and timestamps, invalid enumerations, nested identity references, duplicate JSON members and non-standard constants. Synthetic values are structural examples only, not real keys, signatures or authorizations. Temporary records are removed on normal completion.

The suite first checks effective UUID, date-time and URI format validation. Exit status 2 means blocked by ineffective format validation; 1 means test or infrastructure failure; 0 means all tests passed. Expected schema rejections must match the validator's rejection diagnostic, rather than merely returning nonzero. Duplicate members and non-standard constants expect its ValueError diagnostic. The reference date-time blocker is expected to prevent the full suite from running. No dependency is installed automatically. Semantic validation and operational authorization remain separate requirements.

## Reference structural validation prerequisite enforcement

At repository revision `56292ffb9fef4c533eb279b51fd786c050f71563`, the reference execution of `python3 -B identity/test_validation.py` reported `BLOCKED: ineffective date-time format validation` and exit status 2. This matches the expected blocked-state behavior. Evidence is human-reported terminal output; independent reproduction remains outstanding. The prerequisite check precedes synthetic record generation. None of the 37 structural test cases was executed, and the structural validator itself has not been functionally verified. The missing date-time validation capability continues to block structural validation and permanent identity establishment. Repository development may continue without weakening validation requirements or bypassing system.02 package transaction prerequisites. No package installation or live system configuration change was reported.

## Semantic record consistency

From the repository root, run `python3 -B identity/test_semantics.py` as a non-root user. The isolated in-memory unit tests deliberately exercise semantic checks without structural validation; they do not represent valid operational records. For the file-based validator, see `python3 -B identity/validate_semantics.py --help`. Supply instance, execution and registry paths and each referenced authorization and verification path. The file-based entry point requires effective UUID, date-time and URI checking and structural conformance before semantic checks. Exit 2 means missing format capability, 1 means invalid records or infrastructure failure, and 0 means consistency only.

Checks include instance and repository binding, exact referenced record IDs, procedure/operation/digest binding, chronological history, permitted transitions from backlabel.json, current approval and expiry checks for supplied authorizations in authorized/executing states, registry key uniqueness and identity type consistency, and basic completion evidence consistency. The instance revision is treated as the expected execution revision in this initial implementation. Public key uniqueness compares stored strings, not canonical cryptographic keys. Historical approvals are not treated as currently valid merely because they are structurally consistent.

This is a partial semantic consistency layer, not a transition executor or authorization gate. It does not enforce transition guard evidence, scope interpretation, read-only classification, historical authorization validity at transition time, cryptographic identity binding, signature authenticity, revocation/replay protection, required verification condition coverage, registry revision history or atomic persistence. No operational authority or completion certification follows from a PASS. The RFC 3339 blocker remains applicable to the file-based entry point. No package installation, trust enrollment or live configuration change is included. Functional verification is pending.

## Candidate cryptographic authority checks

Reference revision 22cb9476f120574ce00a57b8cc267602bec0341a: all 11 isolated semantic unit tests passed (exit 0, human-reported, not independently reproduced). The extended semantic suite also checks missing authorization records on authorized paths.

Run `python3 -B identity/test_semantics.py` and `python3 -B identity/test_authority.py` from the repository root as a non-root user, with authorization for disposable test artifacts. The authority suite checks candidate record bindings, exact scope equality, SHA-256 parameter bytes, approval, time window, human identity, active authorization key purpose and self-authorization rejection. Native tests generate disposable keys and verify exact signed bytes, altered bytes, wrong principal and KRL revocation. No permanent keys are created.

The candidate library is not an operational gate. It defines an initial digest encoding of sha256: followed by lowercase hexadecimal SHA-256 of exact parameter bytes, and a single active human authorization key profile with key_purpose authorization. The native wrapper uses /usr/bin/ssh-keygen and a fixed backlabel.authorization namespace. The candidate verifier requires a single-entry allowed-signers snapshot matching the selected registry public key. It is not suitable for direct use with a multi-identity live trust file. Trusted snapshot acquisition, filesystem protection, structural validation, fingerprint verification, trusted scope derivation, key rotation, time trust, atomicity, revocation freshness, replay prevention and integration with transition guards remain outstanding. Caller-supplied records and paths are not trusted by virtue of these checks. The combined candidate verifier is not exercised end-to-end by the isolated tests. No execution eligibility is established, and the RFC 3339 blocker remains. No package or live configuration change is included.

## Candidate trust and enrollment

Reference revision 582b7dd18c1de904065e9839d0f76a81243d91f3: 12 semantic and 10 authority tests passed, both exit 0, human-reported and not independently reproduced. Run the extended authority suite and `python3 -B identity/test_trust.py` from the repository root as non-root with authorization for disposable artifacts.

The trust library checks canonical two-field Ed25519 public keys, SHA256 OpenSSH fingerprints, registry consistency, human-only authorization purpose, and deterministic allowed-signers text. Its live-layout inspection is read-only point-in-time metadata checking, not race-safe trust acquisition. Enrollment uses a 32-byte random nonce encoded as lowercase hex, canonical sorted compact ASCII JSON plus LF, a maximum five-minute lifetime, and the backlabel.enrollment signature namespace. Proof checks exact expected challenge bytes and expected public key, instance and expiry. Proof is not approval. No challenge consumption or permanent enrollment is implemented. The extended authority test exercises the combined candidate verifier with disposable synthetic records, not structural conformance or live trust.

Operational use remains prohibited. Protected challenge issuance and consumption, trusted human approval, registry revision transactions, multi-file atomic activation, recovery, trust snapshot acquisition, structural validation, clock trust, replay protection and transition guards remain outstanding. The allowed-signers generator supports multiple distinct principals but the existing candidate verifier still requires a single selected signer snapshot. No live trust directory, permanent key or package is created. The RFC 3339 blocker remains. Functional verification of the new code is pending.

## Isolated persistence and execution lifecycle

Reference revision c13994524bf40ef7de1a1bed2e31618095ffaba7: 12 semantic, 11 authority and 8 trust tests passed, all exit 0, human-reported and not independently reproduced. Run python3 -B identity/test_persistence.py and python3 -B identity/test_execution.py from the repository root as non-root with authorization for disposable artifacts. The candidate store uses a private existing directory under /tmp, cooperative flock serialization, atomic single-file replacement, file and directory fsync, and persistent consumption markers. It does not create live state. Synthetic transitions consult the contract and consume an authorization identifier before entering executing; a crash between writes may strand approval and requires assessment. Completion is deliberately blocked. No operation is launched. The enrollment consumption helper verifies proof before recording a nonce marker; the authority consumption lookup is advisory only. These helpers are not tested end-to-end in this suite.

This is not a production persistence implementation: flat synthetic files differ from the planned permanent directory layout, the store depends on the existing Python validation module imports, and metadata checks do not provide race-safe protection against same-user or privileged modification. Cooperative locking is not a security boundary. Durable multi-file transactions, protected challenge issuance, authenticated authorization consumption, trusted time, actual transition guard evidence, independent recovery, integrity signatures, concurrency and crash-injection testing, and operational integration remain outstanding. No automatic retry or rollback is authorized. The RFC 3339 blocker remains for structural validation. No live directory, trust configuration, package or operational execution is created.

## Guarded candidate integration

Reference revision 5c30ac5585319c6335dfc8d6912e81fc9b0a4910: all 42 tests passed (12 semantic, 11 authority, 8 trust, 6 persistence, 5 execution), exit 0, human-reported and not independently reproduced. Run python3 -B identity/test_integration.py from the repository root as non-root with authorization for disposable artifacts. The synthetic guarded start checks evidence coverage, registry consistency, exact signed approval, record consistency and expiry under a cooperative store lock, then consumes approval before persisting executing state. Issued enrollment challenges are recorded before proof and consumption. No actual operation is launched. The separate structural-plus-signature helper requires effective format checking and is not exercised by the synthetic integration suite. The older synthetic transition and proof helpers remain test interfaces, not operational gates.

The integrated path deliberately uses synthetic evidence and caller-selected scope, trust, model and condition definitions. It does not establish evidence authenticity, protected trust acquisition, structural conformance, production concurrency or crash safety, revocation freshness, trusted time, completion eligibility or live execution authority. No permanent directories or keys are established. The store now rejects root use, direct directory symlinks and unsafe existing record types before replacement. Same-user mutation and rollback remain outside its protection. RFC 3339, package readiness, boot remediation and independent recovery remain unresolved. Functional verification is pending.

## Native record format profile

Reference revision f848240dac4dafbeb7414b00ce769e80c7d893b9: 48 synthetic tests passed (12 semantic, 11 authority, 8 trust, 6 persistence, 5 execution, 6 integration), exit 0, human-reported and not independently reproduced. The new shared formats.py registers an instance-local date-time checker using Python's standard library. It is a deliberately restricted RFC 3339 subset, not full RFC 3339 conformance: explicit timezone, calendar validity, ASCII syntax, seconds 00–59, up to six fractional digits, known offset (reject -00:00), years 0001–9999 with representable UTC conversion. Leap seconds and higher precision are rejected rather than silently normalized. UUID and URI retain the existing jsonschema checkers and must pass capability checks. Semantic timestamp parsing shares the same profile. No new package is required for the date-time checker. Earlier optional dependency findings are historical and do not authorize installation. Run bash identity/inspect.sh, python3 -B identity/test_formats.py, and python3 -B identity/test_validation.py from the repository root, followed by existing regression suites. Verification remains pending. The profile does not resolve package readiness, boot remediation, independent recovery, protected trust or operational execution.

## Native URI format profile

Reference revision 239796dcd3c6d01ce9c7153e5f0e3d56a7ef8ca1: UUID and timestamp capability checks passed; URI capability failed (inspection exit 1). Six of seven format tests passed, structural tests blocked before execution (exit 2), and all 48 regression tests passed. Evidence is human-reported, not independently reproduced. The shared checker now registers native absolute URI syntax validation: ASCII scheme and components, percent encoding, authority, IPv6/IPvFuture literals, path, query and fragment, with nonempty authority host required for HTTP, HTTPS, SSH and Git. Relative references, raw whitespace, malformed escapes and scoped IPv6 literals are rejected. This is a local syntax profile, not full scheme-specific validation, DNS validation, port range checking, repository availability or trust verification. No extra package is required. Run inspection, format and structural tests and regressions. Operational blockers remain unchanged.

## URI character class correction

Reference revision dbb1358c63cf0afaf72b55ba00027b4b683818ef: inspection passed, all 37 structural and 48 regression tests passed, eight format tests passed and one failed (malformed alphabetic port accepted). Human-reported evidence, not independently reproduced as a full suite. Source inspection established that publication string substitution corrupted two sub-delimiter character classes. Both are restored to the intended RFC 3986 character set; the original negative test is retained and authority and sub-delimiter cases expanded. Independent prepublication Python testing of the reproduced authority defect and corrected URI logic passed 31 URI cases, using a separately reconstructed local test harness, not the complete repository suite. Reference regression testing remains required. No operational readiness or additional package installation is implied.
