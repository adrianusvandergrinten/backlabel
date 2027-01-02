# Operational execution — milestone 06

The first operation is system.01 inspection. The existing script requires root. Agents must not receive general sudo privileges. The internal dispatch primitive accepts only the fixed procedure and operation, reads a root-owned digest-pinned script, uses a fixed interpreter and environment, and retains output for later verification. It is not an authorization gate and must never be exposed via sudo or installed for agent invocation. Direct CLI execution is blocked.

Run `python3 -B operational/test_inspection.py` as an ordinary user from the repository root. Five tests are defined; no live inspection is performed. The prior candidate baseline is 114 current tests plus six earlier native tests, human-reported at 602595997cb7bcb92080195e4f12e1d0c9fe6d31.

Outstanding: protected authorization and replay gate, trust lifecycle, protected state and evidence, independent verification, bounded output handling, deployment and privilege separation verification. Root-controlled installation path and fixed operation name are initial implementation choices. No permanent installation or activation authorized by this publication.
