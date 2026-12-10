import unittest
from pathlib import Path
import yaml
from src.compliance_audit import audit_pod_spec


class TestEnterpriseBaseline(unittest.TestCase):
    def test_compliant_pod_spec_passes(self) -> None:
        spec = {
            "containers": [
                {
                    "name": "api",
                    "image": "python@sha256:abcdef123456",
                    "securityContext": {"privileged": False},
                    "resources": {"limits": {"cpu": "250m", "memory": "256Mi"}},
                }
            ]
        }
        self.assertEqual(audit_pod_spec(spec), [])

    def test_hobbyist_shortcuts_flagged(self) -> None:
        bad_spec = {
            "hostNetwork": True,
            "containers": [
                {
                    "name": "hobby",
                    "image": "nginx:latest",
                    "securityContext": {"privileged": True},
                }
            ],
        }
        errs = audit_pod_spec(bad_spec)
        self.assertEqual(len(errs), 4)

    def test_kyverno_policy_valid_yaml(self) -> None:
        policy = yaml.safe_load(Path("deploy/kyverno-enterprise-baseline.yaml").read_text(encoding="utf-8"))
        self.assertEqual(policy["kind"], "ClusterPolicy")
        self.assertEqual(len(policy["spec"]["rules"]), 2)


if __name__ == "__main__":
    unittest.main()
