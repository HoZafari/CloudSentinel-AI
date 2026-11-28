# Proof gate integration: CloudSentinel AI

Cloud remediation is gated by a proof that binds the authenticated pipeline or
operator, tenant, provider, cloud account, region, action, ordered resource
identifiers, exact Terraform plan digest, policy version and approval. The
resource URI and payload digest prevent a valid approval for one account,
region, resource set or plan from being reused for another.

The gate must run after plan generation and policy evaluation, and immediately
before apply/remediation. Recompute the digest from the exact immutable plan
artifact that will be applied; do not trust a digest supplied by the caller.
Bind the approval record to the same digest and change request. Use a separate
approval for each material plan change.

Run tests with pytest. This adapter does not execute Terraform or replace
cloud IAM, state locking, plan signing, drift detection or change management.
