"""Enterprise baseline compliance evaluator for Kubernetes workload manifests."""

from typing import Any, Dict, List


def _is_image_pinned(image: str) -> bool:
    if not image:
        return False
    if "@sha256:" in image:
        return True
    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return False
    tag = last_segment.rsplit(":", 1)[-1].strip().lower()
    return bool(tag) and tag != "latest"


def audit_pod_spec(pod_spec: Dict[str, Any]) -> List[str]:
    """Flag hobbyist shortcuts in a Pod/Deployment template spec (containers + initContainers)."""
    violations: List[str] = []
    if pod_spec.get("hostNetwork") is True:
        violations.append("hostNetwork: true is forbidden under enterprise baseline")

    all_containers = list(pod_spec.get("containers") or []) + list(pod_spec.get("initContainers") or [])
    for container in all_containers:
        name = container.get("name", "<unnamed>")
        image = str(container.get("image", ""))
        if not _is_image_pinned(image):
            violations.append(f"{name}: image must pin a version tag or @sha256 digest (no :latest or untagged)")

        sec_ctx = container.get("securityContext") or {}
        if sec_ctx.get("privileged") is True:
            violations.append(f"{name}: privileged containers are forbidden")

        limits = (container.get("resources") or {}).get("limits") or {}
        if not limits.get("cpu") or not limits.get("memory"):
            violations.append(f"{name}: cpu and memory resource limits are required")
    return violations
