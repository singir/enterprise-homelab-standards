"""Enterprise baseline compliance evaluator for Kubernetes workload manifests."""

from typing import Any, Dict, List


def audit_pod_spec(pod_spec: Dict[str, Any]) -> List[str]:
    """Flag hobbyist shortcuts in a Pod/Deployment template spec."""
    violations: List[str] = []
    if pod_spec.get("hostNetwork") is True:
        violations.append("hostNetwork: true is forbidden under enterprise baseline")

    for container in pod_spec.get("containers") or []:
        name = container.get("name", "<unnamed>")
        image = str(container.get("image", ""))
        if not image or image.endswith(":latest") or (":" not in image and "@sha256:" not in image):
            violations.append(f"{name}: image must pin a version tag or @sha256 digest (no :latest)")

        sec_ctx = container.get("securityContext") or {}
        if sec_ctx.get("privileged") is True:
            violations.append(f"{name}: privileged containers are forbidden")

        limits = (container.get("resources") or {}).get("limits") or {}
        if not limits.get("cpu") or not limits.get("memory"):
            violations.append(f"{name}: cpu and memory resource limits are required")
    return violations
