# Operational execution — milestone 06

The first operation is system.01 inspection. The existing script requires root. Agents must not receive general sudo privileges. The internal dispatch primitive accepts only the fixed procedure and operation, reads a root-owned digest-pinned script, uses a fixed interpreter and environment, and retains output for later verification. It is not an authorization gate and must never be exposed via sudo or installed for agent invocation. Direct CLI execution is blocked.

Run `python3 -B operational/test_inspection.py` as an ordinary user from the repository root. Five tests are defined; no live inspection is performed. The prior candidate baseline is 114 current tests plus six earlier native tests, human-reported at 602595997cb7bcb92080195e4f12e1d0c9fe6d31.

Outstanding: protected authorization and replay gate, trust lifecycle, protected state and evidence, independent verification, bounded output handling, deployment and privilege separation verification. Root-controlled installation path and fixed operation name are initial implementation choices. No permanent installation or activation authorized by this publication.

## Protected gate candidate

At 68f3e8ce9f15bb67aefbe6394e8d5694bf049d2a, five dispatch tests passed on the reference server (human-reported, not independently reproduced). The cumulative baseline is 125. Gate primitives now define protected file acquisition, exclusive durable record creation, state locking, fixed policy binding, registry-derived signer snapshots and independent evidence binding. Ten nonprivileged tests are defined: python3 -B operational/test_gate.py. The run and completion entrypoints deliberately reject all requests. Actual orchestration, durable replay consumption and signed evidence retention are not yet wired together. Trust updates must share a protected lock before activation; the pending marker alone is insufficient. Root-owned code installation, isolated Python import paths, bounded output, enrollment, recovery and independent operational verification remain prerequisites. The new policy path and private state directory are proposed, not installed. No live operation is authorized by this publication.

## Internal orchestration review

The internal execute_reviewed and verify_reviewed functions now connect authorization, exclusive consumption, dispatch, output retention and signed verification. Public entrypoints remain disabled. No privileged invocation is permitted from the checkout. This code has not been functionally tested. The trust-update lock protocol, bounded subprocess output, complete schema-compatible lifecycle persistence, protected import/deployment procedure and end-to-end negative tests remain outstanding. Evidence output above the protected read limit blocks completion. Independent recovery and enrollment remain prerequisites. Do not activate these functions yet.
