from __future__ import annotations
from typing import Any
from cloudsentinel.models import Finding, ScanReport, Severity

WEIGHT = {Severity.LOW: 5, Severity.MEDIUM: 15, Severity.HIGH: 30, Severity.CRITICAL: 50}

class TerraformPlanScanner:
    """Static checks over Terraform plan JSON; never applies changes."""

    def scan(self, plan: dict[str, Any], threshold: int = 30) -> ScanReport:
        if not isinstance(plan, dict) or not isinstance(plan.get("resource_changes", []), list):
            raise ValueError("Invalid Terraform plan JSON: resource_changes must be a list")
        findings: list[Finding] = []
        for change in plan.get("resource_changes", []):
            if not isinstance(change, dict):
                continue
            address = str(change.get("address", "unknown"))
            resource_type = str(change.get("type", ""))
            change_data = change.get("change") or {}
            after = change_data.get("after") or {}
            actions = change_data.get("actions", [])
            if not isinstance(after, dict) or actions == ["delete"]:
                continue
            findings.extend(self._scan_resource(address, resource_type, after))
        score = min(100, sum(WEIGHT[item.severity] for item in findings))
        decision = "block" if score >= threshold else "review" if findings else "allow"
        return ScanReport(tuple(findings), score, decision)

    def _scan_resource(self, address: str, kind: str, after: dict[str, Any]) -> list[Finding]:
        out: list[Finding] = []
        def add(rule: str, provider: str, severity: Severity, title: str, rationale: str, fix: str) -> None:
            out.append(Finding(rule, provider, address, severity, title, rationale, fix))

        if kind == "aws_iam_policy" or kind == "aws_iam_role_policy":
            import json
            raw = after.get("policy")
            try:
                policy = json.loads(raw) if isinstance(raw, str) else raw
            except (TypeError, ValueError):
                policy = None
            for statement in (policy or {}).get("Statement", []) if isinstance(policy, dict) else []:
                actions = statement.get("Action", []) if isinstance(statement, dict) else []
                resources = statement.get("Resource", []) if isinstance(statement, dict) else []
                if actions == "*" or "*" in (actions if isinstance(actions, list) else []):
                    if resources == "*" or "*" in (resources if isinstance(resources, list) else []):
                        add("AWS-IAM-001", "aws", Severity.CRITICAL, "Wildcard IAM permissions",
                            "Policy grants wildcard actions on wildcard resources.",
                            "Replace wildcard actions/resources with least-privilege statements.")

        if kind == "aws_security_group":
            for ingress in after.get("ingress", []) or []:
                cidrs = ingress.get("cidr_blocks", []) or []
                ports = {ingress.get("from_port"), ingress.get("to_port")}
                if "0.0.0.0/0" in cidrs and (22 in ports or 3389 in ports or ingress.get("from_port") == 0):
                    add("AWS-NET-001", "aws", Severity.CRITICAL, "Publicly exposed administrative port",
                        "SSH/RDP or all ports are reachable from the public internet.",
                        "Restrict source CIDRs to approved administrative networks and use managed access.")

        if kind == "aws_s3_bucket" and after.get("acl") in {"public-read", "public-read-write"}:
            add("AWS-S3-001", "aws", Severity.HIGH, "Public S3 bucket ACL",
                "Bucket ACL permits public read or write access.", "Use private ACLs and enforce S3 Block Public Access.")

        if kind == "azurerm_storage_account":
            if after.get("allow_blob_public_access") is True:
                add("AZ-STO-001", "azure", Severity.HIGH, "Public blob access enabled",
                    "Storage account permits anonymous blob access.", "Disable allow_blob_public_access unless explicitly approved.")
            if (after.get("network_rules") or {}).get("default_action") == "Allow":
                add("AZ-NET-001", "azure", Severity.HIGH, "Storage network default action allows",
                    "Storage network rules default to Allow.", "Set default_action to Deny and allowlist required networks.")

        if kind == "google_project_iam_member" and after.get("member") in {"allUsers", "allAuthenticatedUsers"}:
            add("GCP-IAM-001", "gcp", Severity.CRITICAL, "Public project IAM binding",
                "Project IAM binding grants access to all users or all authenticated users.",
                "Remove public principal and grant access to specific identities or groups.")

        if kind in {"kubernetes_pod", "kubernetes_deployment", "kubernetes_stateful_set"}:
            spec = after.get("spec", {}) or {}
            if isinstance(spec, list) and spec:
                spec = spec[0]
            pod_spec = spec.get("template", [{}])[0].get("spec", {}) if "template" in spec else spec
            containers = pod_spec.get("container", []) or pod_spec.get("containers", []) or []
            for container in containers:
                security = container.get("security_context", {}) or {}
                if security.get("privileged") is True:
                    add("K8S-SEC-001", "kubernetes", Severity.CRITICAL, "Privileged container",
                        "Container is configured to run in privileged mode.", "Disable privileged mode and grant only required Linux capabilities.")
                if security.get("allow_privilege_escalation") is True:
                    add("K8S-SEC-002", "kubernetes", Severity.HIGH, "Privilege escalation enabled",
                        "Container may gain additional privileges at runtime.", "Set allowPrivilegeEscalation=false and apply a restricted security context.")
            if pod_spec.get("host_network") is True:
                add("K8S-NET-001", "kubernetes", Severity.HIGH, "Pod uses host network",
                    "Pod shares the host network namespace.", "Disable host networking unless a documented exception exists.")
        return out
