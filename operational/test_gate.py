#!/usr/bin/env python3
import unittest
from uuid import uuid4
from gate import (approval_binding, policy_parameters, digest, canonical,
                  verification_binding, run_candidate, complete_candidate)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.policy = dict(instance_id=str(uuid4()), executor_identity=str(uuid4()),
                           repository_commit="a"*40, executor_uid=1000, script_sha256="b"*64)
        self.approval = dict(instance_id=self.policy["instance_id"],
                             repository_commit=self.policy["repository_commit"],
                             execution_id=str(uuid4()), authorization_id=str(uuid4()),
                             authorizer_identity=str(uuid4()), procedure_id="system.01",
                             operation="inspect", scope="read_only_system_inspection",
                             parameters_digest="sha256:"+digest(policy_parameters(self.policy)))
        self.evidence = {"exit_status": 0, "termination": "exited", "stdout_sha256": "c"*64}
        self.verification = {k:self.approval[k] for k in
                             ("instance_id","execution_id","procedure_id","operation","repository_commit")}
        self.verification.update(verification_id=str(uuid4()), verifier_identity=str(uuid4()),
                                 outcome="passed", unresolved_findings=[],
                                 conditions=[dict(condition="inspection_evidence_reviewed",
                                 outcome="passed", evidence={"sha256":digest(canonical(self.evidence))})])

    def test_binding(self):
        approval_binding(self.approval, self.policy)

    def test_wrong_operation(self):
        self.approval["operation"] = "bash"
        with self.assertRaisesRegex(ValueError, "operation_not_allowed"):
            approval_binding(self.approval, self.policy)

    def test_wrong_scope(self):
        self.approval["scope"] = "all"
        with self.assertRaisesRegex(ValueError, "scope_mismatch"):
            approval_binding(self.approval, self.policy)

    def test_script_change(self):
        self.policy["script_sha256"] = "c"*64
        with self.assertRaisesRegex(ValueError, "parameter_digest_mismatch"):
            approval_binding(self.approval, self.policy)

    def test_self_authorization(self):
        self.approval["authorizer_identity"] = self.policy["executor_identity"]
        with self.assertRaisesRegex(ValueError, "self_authorization"):
            approval_binding(self.approval, self.policy)

    def test_verification(self):
        verification_binding(self.verification, self.approval, self.policy, self.evidence)

    def test_evidence_change(self):
        self.evidence["stdout_sha256"] = "d"*64
        with self.assertRaisesRegex(ValueError, "evidence_binding"):
            verification_binding(self.verification, self.approval, self.policy, self.evidence)

    def test_failed_inspection(self):
        self.evidence["exit_status"] = 1
        with self.assertRaisesRegex(ValueError, "inspection_failed"):
            verification_binding(self.verification, self.approval, self.policy, self.evidence)

    def test_self_verification(self):
        self.verification["verifier_identity"] = self.approval["authorizer_identity"]
        with self.assertRaisesRegex(ValueError, "independent_verifier_required"):
            verification_binding(self.verification, self.approval, self.policy, self.evidence)

    def test_disabled(self):
        for fn in (run_candidate, complete_candidate):
            with self.assertRaisesRegex(ValueError, "deployment_not_authorized"):
                fn(b"", b"")


if __name__ == "__main__":
    unittest.main(verbosity=2)
