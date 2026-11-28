# CloudSentinel AI

**Multi-cloud infrastructure security analysis for Terraform plans.** CloudSentinel AI provides deterministic policy checks across AWS, Azure, GCP, and Kubernetes resources before infrastructure changes are applied.

> Status: research-grade reference implementation. The current version scans Terraform plan JSON and produces findings with remediation guidance. It does not call cloud APIs, mutate infrastructure, or execute AI-generated remediation.

## Detection coverage

| Provider | Example checks |
|---|---|
| AWS | Wildcard IAM actions/resources, public SSH/RDP ingress, public S3 ACL |
| Azure | Anonymous blob access, storage network default allow |
| GCP | `allUsers` / `allAuthenticatedUsers` project IAM binding |
| Kubernetes | Privileged containers, privilege escalation, host networking |

## Architecture

```mermaid
flowchart TD
  A[Terraform Plan JSON] --> B[Plan Normalizer]
  B --> C[Provider Rule Packs]
  C --> D[Finding Aggregator]
  D --> E[Severity + Risk Score]
  E --> F{Policy Threshold}
  F -->|allow| G[CI Pipeline Continues]
  F -->|review| H[Security Review]
  F -->|block| I[Deployment Gate Fails]
  D --> J[Remediation Guidance]
```

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
```

Generate a plan JSON with Terraform (`terraform plan -out=tfplan && terraform show -json tfplan > plan.json`) and pass the decoded object to `TerraformPlanScanner.scan`.

## Example

```python
import json
from cloudsentinel.scanner import TerraformPlanScanner

with open("plan.json", encoding="utf-8") as handle:
    report = TerraformPlanScanner().scan(json.load(handle))
print(report.decision, report.risk_score)
for finding in report.findings:
    print(finding.rule_id, finding.resource_address, finding.remediation)
```

## Production integration requirements

- Add provider-specific schema/version compatibility tests against real Terraform plan fixtures.
- Integrate policy packs with OPA/Conftest or another Policy-as-Code engine.
- Add exceptions with owner, rationale, expiry, and approval metadata.
- Sign and retain scan artifacts; correlate findings to the exact plan digest and commit SHA.
- Add drift detection from cloud inventory and runtime posture sources.
- Treat AI-generated remediation as a proposal; require review and a new plan scan before apply.

## Licence

Apache License 2.0. See `LICENSE`.
