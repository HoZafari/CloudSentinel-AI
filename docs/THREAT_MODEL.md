# CloudSentinel AI threat model

## Assets

Terraform plans, cloud IAM policies, network exposure, storage data, Kubernetes workloads, deployment credentials, and production change integrity.

## Trust boundaries

1. CI artifact to scanner: plan JSON is untrusted input and must be size/schema validated.
2. Scanner to deployment gate: findings and scores determine whether a plan proceeds.
3. Remediation proposal to operator: generated guidance is not an executable change.
4. CI to cloud provider: apply credentials must be short-lived and scoped independently of the scanner.

## Threats and controls

| Threat | Control | Residual risk |
|---|---|---|
| IAM privilege escalation | Wildcard action/resource detection | Complex policy conditions and inherited permissions need deeper analysis |
| Public network exposure | Public SSH/RDP ingress detection | Other protocols and IPv6 ranges require additional rules |
| Public data exposure | S3 ACL and Azure blob public access checks | Bucket/account-level controls and policy interactions need full context |
| Public GCP project access | allUsers/allAuthenticatedUsers check | Effective IAM inheritance is not evaluated |
| Container breakout | Privileged and privilege-escalation checks | Runtime kernel/configuration controls remain external |
| Scanner bypass | Invalid plan structure rejected | Full Terraform schema compatibility and parser fuzzing required |

## Safety invariants

- Scanner never applies infrastructure changes.
- Deletion-only changes are not treated as newly created exposure.
- Invalid plan structure is rejected.
- Remediation guidance is advisory and must be re-planned and re-scanned before apply.
