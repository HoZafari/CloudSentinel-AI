"""Proof gate for cloud remediation and infrastructure changes."""
from __future__ import annotations
import hashlib
import json
from typing import Any, Mapping, Protocol

class ProofVerifier(Protocol):
    def verify_and_consume(self, token: str, **context: Any) -> Any: ...

def canonical_input_digest(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

def authorize_cloud_change(verifier: ProofVerifier, token: str, *,
    subject: str, tenant: str, audience: str, provider: str, account_id: str,
    region: str, action: str, resource_ids: list[str], plan_digest: str,
    policy_version: str, approval_id: str, approval_digest: str) -> Any:
    """Verify an exact cloud account/region/resource set and plan digest."""
    if not provider or not account_id or not region or not tenant or not action:
        raise ValueError("provider, account, region, tenant and action are required")
    if not resource_ids or any(not isinstance(item, str) or not item for item in resource_ids):
        raise ValueError("resource_ids must contain non-empty resource identifiers")
    if len(plan_digest) != 64 or any(c not in "0123456789abcdef" for c in plan_digest):
        raise ValueError("plan_digest must be a lowercase SHA-256 digest")
    payload = {"provider": provider, "account_id": account_id, "region": region,
               "action": action, "resource_ids": list(resource_ids),
               "plan_digest": plan_digest}
    return verifier.verify_and_consume(token, subject=subject, tenant=tenant,
        audience=audience, tool="cloudsentinel.apply", action=action,
        resource=f"cloud://{provider}/{account_id}/{region}",
        input_digest=canonical_input_digest(payload), policy_version=policy_version,
        approval_id=approval_id, approval_digest=approval_digest)
