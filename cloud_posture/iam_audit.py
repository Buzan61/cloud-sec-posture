"""AWS / Cloud IAM JSON policy document auditor."""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path
from typing import Any

from cloud_posture.models import Finding, Severity, ensure_list

# Privilege escalation actions mapped to risk rationale.
PRIVILEGE_ESCALATION_ACTIONS: dict[str, str] = {
    "iam:passrole": (
        "Allows passing privileged IAM roles to compute services (EC2/Lambda/ECS) "
        "to execute code with elevated permissions."
    ),
    "iam:createpolicyversion": (
        "Allows creating a new default policy version with arbitrary administrative permissions."
    ),
    "iam:setdefaultpolicyversion": (
        "Allows activating an older, potentially more permissive policy version."
    ),
    "iam:attachuserpolicy": (
        "Allows attaching arbitrary managed policies (e.g., AdministratorAccess) to a user."
    ),
    "iam:attachrolepolicy": (
        "Allows attaching arbitrary managed policies to a role."
    ),
    "iam:attachgrouppolicy": (
        "Allows attaching arbitrary managed policies to a group."
    ),
    "iam:putuserpolicy": (
        "Allows embedding an inline administrative policy directly onto a user."
    ),
    "iam:putrolepolicy": (
        "Allows embedding an inline administrative policy directly onto a role."
    ),
    "iam:createaccesskey": (
        "Allows minting persistent API credentials for other IAM users."
    ),
    "iam:updateassumerolepolicy": (
        "Allows modifying role trust relationships to grant assume-role access to external principals."
    ),
}

# Sensitive actions that should enforce MFA when invoked by human principals.
SENSITIVE_MFA_PATTERNS: tuple[str, ...] = (
    "*",
    "iam:*",
    "iam:createuser",
    "iam:createaccesskey",
    "iam:createpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:passrole",
    "iam:delete*",
    "sts:assumerole",
    "kms:*",
    "kms:disablekey",
    "kms:schedulekeydeletion",
    "s3:deletebucket",
    "ec2:terminateinstances",
    "rds:deletedbinstance",
    "organizations:*",
)

RESTRICTIVE_CONDITION_KEYS: frozenset[str] = frozenset(
    {
        "aws:sourcearn",
        "aws:sourceaccount",
        "aws:principalorgid",
        "aws:principalarn",
        "aws:principalaccount",
        "aws:sourceip",
        "aws:sourcevpc",
        "aws:sourcevpce",
        "aws:multifactorauthpresent",
        "aws:userid",
        "sts:externalid",
    }
)


def is_iam_policy_document(data: Any) -> bool:
    """Return True if parsed JSON looks like an IAM policy or wrapper structure."""
    if not isinstance(data, dict):
        return False
    iam_keys = {
        "Statement",
        "PolicyDocument",
        "AssumeRolePolicyDocument",
        "Policies",
    }
    return any(key in data for key in iam_keys)


def _action_matches(pattern: str, target: str) -> bool:
    """Case-insensitive glob match for AWS IAM action strings."""
    norm_pattern = pattern.strip().lower()
    norm_target = target.strip().lower()
    if norm_pattern in {"*", "*:*"}:
        return True
    return fnmatch.fnmatchcase(norm_target, norm_pattern)


def _is_wildcard_resource(resource: str) -> bool:
    """Return True if the Resource value grants unrestricted or account-wildcard scope."""
    norm = resource.strip().lower()
    return norm in {"*", "arn:aws:iam::*:role/*", "arn:*:iam::*:role/*"}


def _has_mfa_condition(condition: Any) -> bool:
    """Check whether an IAM Condition block enforces Multi-Factor Authentication."""
    if not isinstance(condition, dict):
        return False

    for op_key, op_body in condition.items():
        if not isinstance(op_body, dict):
            continue
        op_lower = op_key.lower()
        for cond_key, cond_val in op_body.items():
            key_lower = cond_key.lower()
            if key_lower == "aws:multifactorauthpresent" and op_lower in {
                "bool",
                "boolifexists",
            }:
                values = [str(v).strip().lower() for v in ensure_list(cond_val)]
                if "true" in values:
                    return True
            if key_lower == "aws:multifactorauthage" and op_lower.startswith(
                "numericlessthan"
            ):
                return True
    return False


def _has_restrictive_condition(condition: Any) -> bool:
    """Return True if an IAM Condition block contains recognized access constraints."""
    if not isinstance(condition, dict) or not condition:
        return False

    for op_body in condition.values():
        if not isinstance(op_body, dict):
            continue
        for cond_key, cond_val in op_body.items():
            if cond_key.lower() in RESTRICTIVE_CONDITION_KEYS and cond_val not in (
                None,
                "",
                [],
            ):
                return True
    return False


def _extract_broad_principals(principal: Any) -> list[str]:
    """Return wildcard Principal entries found in a trust or resource policy."""
    broad: list[str] = []
    if principal == "*":
        return ["*"]
    if isinstance(principal, dict):
        for p_type, p_vals in principal.items():
            for item in ensure_list(p_vals):
                item_str = str(item).strip()
                if item_str == "*" or item_str.endswith(":*"):
                    broad.append(f"{p_type}:{item_str}")
    elif isinstance(principal, list):
        for item in principal:
            if str(item).strip() == "*":
                broad.append("*")
    return broad


def _is_service_only_principal(principal: Any) -> bool:
    """Return True if Principal exclusively specifies AWS service principals."""
    if not isinstance(principal, dict) or not principal:
        return False
    keys = {k.lower() for k in principal.keys()}
    if keys != {"service"}:
        return False
    return all(str(v).strip() != "*" for v in ensure_list(principal.get("Service")))


def _extract_policy_documents(
    data: Any, default_name: str
) -> list[tuple[str, dict[str, Any]]]:
    """Extract (policy_name, policy_doc) pairs from raw or wrapped IAM JSON."""
    docs: list[tuple[str, dict[str, Any]]] = []
    if not isinstance(data, dict):
        return docs

    if "Statement" in data:
        name = str(data.get("PolicyName") or data.get("RoleName") or default_name)
        docs.append((name, data))

    for wrapper_key in ("PolicyDocument", "AssumeRolePolicyDocument", "Document"):
        nested = data.get(wrapper_key)
        if isinstance(nested, dict) and "Statement" in nested:
            base = str(data.get("PolicyName") or data.get("RoleName") or default_name)
            docs.append((f"{base}:{wrapper_key}", nested))

    policies = data.get("Policies")
    if isinstance(policies, list):
        for idx, entry in enumerate(policies):
            if isinstance(entry, dict):
                entry_name = str(entry.get("PolicyName") or f"{default_name}[{idx}]")
                docs.extend(_extract_policy_documents(entry, entry_name))

    return docs


def audit_iam_policy_dict(
    policy_data: dict[str, Any],
    source_file: str = "<memory>",
    policy_name: str | None = None,
) -> list[Finding]:
    """Audit an IAM policy dictionary (raw or wrapped) and return findings."""
    findings: list[Finding] = []
    base_name = policy_name or Path(source_file).stem
    documents = _extract_policy_documents(policy_data, base_name)

    for doc_name, doc in documents:
        statements = ensure_list(doc.get("Statement"))
        for idx, stmt in enumerate(statements):
            if not isinstance(stmt, dict):
                continue
            if str(stmt.get("Effect", "")).strip().lower() != "allow":
                continue

            sid = str(stmt.get("Sid") or f"Statement[{idx}]")
            resource_label = f"{doc_name} ({sid})"
            actions = [str(a) for a in ensure_list(stmt.get("Action"))]
            resources = [str(r) for r in ensure_list(stmt.get("Resource"))]
            condition = stmt.get("Condition")
            principal = stmt.get("Principal")

            # 1. Full administrative wildcard: Action "*" + Resource "*"
            has_full_action = any(a.strip() in {"*", "*:*"} for a in actions)
            has_full_resource = any(r.strip() == "*" for r in resources)
            is_full_admin = has_full_action and has_full_resource

            if is_full_admin:
                findings.append(
                    Finding(
                        rule_id="IAM-001",
                        title="Full Administrative Wildcard Privileges",
                        severity=Severity.CRITICAL,
                        resource=resource_label,
                        source_file=source_file,
                        description=(
                            "IAM statement grants unrestricted administrative access "
                            "with Action '*' and Resource '*'."
                        ),
                        remediation=(
                            "Replace wildcard Action and Resource with least-privilege "
                            "service actions and explicit resource ARNs."
                        ),
                        evidence={"actions": actions, "resources": resources},
                    )
                )

            # 2. Privilege escalation patterns
            matched_privesc: list[str] = []
            for action in actions:
                if is_full_admin and action.strip() in {"*", "*:*"}:
                    continue
                for privesc_action in PRIVILEGE_ESCALATION_ACTIONS:
                    if _action_matches(action, privesc_action):
                        matched_privesc.append(privesc_action)

            # Also explicitly check sts:AssumeRole on wildcard resources
            assume_role_wildcard = any(
                _action_matches(action, "sts:AssumeRole") for action in actions
            ) and any(_is_wildcard_resource(r) for r in resources)
            if assume_role_wildcard and not (
                is_full_admin and all(a.strip() in {"*", "*:*"} for a in actions)
            ):
                matched_privesc.append("sts:assumerole (on *)")

            if matched_privesc:
                unique_privesc = sorted(set(matched_privesc))
                findings.append(
                    Finding(
                        rule_id="IAM-002",
                        title="IAM Privilege Escalation Pattern Detected",
                        severity=Severity.HIGH,
                        resource=resource_label,
                        source_file=source_file,
                        description=(
                            "Statement permits high-risk privilege escalation actions: "
                            + ", ".join(unique_privesc)
                            + "."
                        ),
                        remediation=(
                            "Restrict IAM role passing/policy modification permissions "
                            "to approved target ARNs, enforce Permissions Boundaries, "
                            "and scope sts:AssumeRole to specific role ARNs."
                        ),
                        evidence={
                            "escalation_vectors": unique_privesc,
                            "resources": resources,
                        },
                    )
                )

            # 3. Missing MFA enforcement on sensitive actions
            if actions and not _is_service_only_principal(principal):
                sensitive_hits = [
                    action
                    for action in actions
                    if any(
                        _action_matches(action, sens)
                        or _action_matches(sens, action)
                        for sens in SENSITIVE_MFA_PATTERNS
                    )
                ]
                if sensitive_hits and not _has_mfa_condition(condition):
                    findings.append(
                        Finding(
                            rule_id="IAM-003",
                            title="Missing MFA Enforcement on Sensitive Actions",
                            severity=Severity.MEDIUM,
                            resource=resource_label,
                            source_file=source_file,
                            description=(
                                "Statement permits sensitive IAM/infrastructure actions "
                                "without requiring aws:MultiFactorAuthPresent."
                            ),
                            remediation=(
                                'Add a Condition block enforcing {"Bool": '
                                '{"aws:MultiFactorAuthPresent": "true"}}.'
                            ),
                            evidence={
                                "sensitive_actions": sensitive_hits,
                                "condition": condition or {},
                            },
                        )
                    )

            # 4. Overly broad Principal "*" trust/resource policies without Condition
            broad_principals = _extract_broad_principals(principal)
            if broad_principals and not _has_restrictive_condition(condition):
                findings.append(
                    Finding(
                        rule_id="IAM-004",
                        title="Unrestricted Wildcard Principal in Policy",
                        severity=Severity.CRITICAL,
                        resource=resource_label,
                        source_file=source_file,
                        description=(
                            "Policy statement grants access to wildcard Principal(s) "
                            f"({', '.join(broad_principals)}) without a restrictive Condition."
                        ),
                        remediation=(
                            "Specify explicit AWS account/role ARNs in Principal or "
                            "constrain access with Condition keys such as "
                            "aws:SourceArn, aws:SourceAccount, or aws:PrincipalOrgID."
                        ),
                        evidence={
                            "broad_principals": broad_principals,
                            "condition": condition or {},
                        },
                    )
                )

    return findings


def audit_iam_policy_file(file_path: str | Path) -> list[Finding]:
    """Load and audit an IAM JSON policy file."""
    path = Path(file_path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not is_iam_policy_document(raw):
        return []
    return audit_iam_policy_dict(raw, source_file=str(path), policy_name=path.stem)
