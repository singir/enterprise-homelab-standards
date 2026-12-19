import unittest
from pathlib import Path
import yaml

from src.compliance_audit import audit_pod_spec


class TestComplianceAudit(unittest.TestCase):
    def test_compliant_spec_and_registry_port_tag(self) -> None:
        spec = {
            "initContainers": [
                {
                    "name": "init",
                    "image": "registry.local:5000/init@sha256:" + "a" * 64,
                    "securityContext": {"privileged": False},
                    "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}},
                }
            ],
            "containers": [
                {
                    "name": "app",
                    "image": "registry.local:5000/app:v1.2.0",
                    "securityContext": {"privileged": False},
                    "resources": {"limits": {"cpu": "250m", "memory": "256Mi"}},
                }
            ],
        }
        self.assertEqual(audit_pod_spec(spec), [])

    def test_hobbyist_shortcuts_and_untagged_registry_port_and_init(self) -> None:
        bad_spec = {
            "hostNetwork": True,
            "initContainers": [
                {
                    "name": "bad-init",
                    "image": "registry.local:5000/app",
                    "securityContext": {"privileged": True},
                }
            ],
            "containers": [
                {
                    "name": "hobby",
                    "image": "nginx:latest",
                    "securityContext": {"privileged": True},
                }
            ],
        }
        errs = audit_pod_spec(bad_spec)
        self.assertEqual(len(errs), 7)
        self.assertTrue(any("bad-init: image must pin" in e for e in errs))

    def test_kyverno_policy_valid_yaml(self) -> None:
        policy = yaml.safe_load(Path("deploy/kyverno-enterprise-baseline.yaml").read_text(encoding="utf-8"))
        self.assertEqual(policy["kind"], "ClusterPolicy")
        self.assertEqual(len(policy["spec"]["rules"]), 2)


if __name__ == "__main__":
    unittest.main()
