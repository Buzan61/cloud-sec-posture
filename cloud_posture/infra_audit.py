"""Cloud infrastructure JSON/YAML snapshot and Terraform (.tf) auditor."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from cloud_posture.models import Finding, Severity, ensure_list

SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    27017: "MongoDB",
    6379: "Redis",
}

PUBLIC_ACLS: frozenset[str] = frozenset(
    {"public-read", "public-read-write", "authenticated-read"}
)

PUBLIC_CIDRS: frozenset[str] = frozenset({"0.0.0.0/0", "::/0"})

INFRA_SNAPSHOT_KEYS: frozenset[str] = frozenset(
    {
        "s3_buckets",
        "ebs_volumes",
        "storage_volumes",
        "rds_instances",
        "security_groups",
        "cloudtrail",
        "cloudtrails",
        "vpcs",
        "vpc_flow_logs",
    }
)

_BLOCK_HEADER_RE = re.compile(
    r'^(resource|data|module|provider|variable|output|locals|terraform)\b([^{]*)\{'
)


def is_infra_snapshot(data: Any) -> bool:
    """Return True if parsed JSON/YAML resembles an infrastructure posture snapshot."""
    if not isinstance(data, dict):
        return False
    return any(key in data for key in INFRA_SNAPSHOT_KEYS)


def _strip_hcl_comments(text: str) -> str:
    """Strip #, //, and /* ... */ comments from HCL text while preserving quoted strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def _find_matching_delimiter(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Find the index of the matching closing delimiter, respecting string literals."""
    depth = 0
    i = open_idx
    n = len(text)
    in_string = False

    while i < n:
        ch = text[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return i
        i += 1

    return n - 1


def _split_top_level_items(text: str) -> list[str]:
    """Split comma-separated HCL list items without breaking nested quotes/brackets."""
    items: list[str] = []
    current: list[str] = []
    in_string = False
    depth = 0
    i = 0

    while i < len(text):
        ch = text[i]
        if in_string:
            current.append(ch)
            if ch == "\\" and i + 1 < len(text):
                current.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
                current.append(ch)
            elif ch in "[{(":
                depth += 1
                current.append(ch)
            elif ch in "]})":
                depth = max(0, depth - 1)
                current.append(ch)
            elif ch == "," and depth == 0:
                item = "".join(current).strip()
                if item:
                    items.append(item)
                current = []
                i += 1
                continue
            else:
                current.append(ch)
        i += 1

    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return items


def _parse_hcl_value(raw: str) -> Any:
    """Convert an HCL literal expression (string, bool, int, list, map) to Python."""
    val = raw.strip()
    if not val:
        return ""
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return val[1:-1]
    lower = val.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        return [_parse_hcl_value(item) for item in _split_top_level_items(inner)]
    if val.startswith("{") and val.endswith("}"):
        return _parse_hcl_body(val[1:-1])
    return val


def _parse_hcl_body(body: str) -> dict[str, Any]:
    """Parse attributes and nested blocks inside an HCL block body."""
    parsed: dict[str, Any] = {"_blocks": {}}
    i = 0
    n = len(body)

    while i < n:
        while i < n and body[i] in " \t\r\n;":
            i += 1
        if i >= n:
            break

        # Read identifier
        ident_match = re.match(r"([A-Za-z0-9_-]+)", body[i:])
        if not ident_match:
            i += 1
            continue

        key = ident_match.group(1)
        i += ident_match.end()
        while i < n and body[i] in " \t":
            i += 1

        # Attribute assignment: key = expr
        if i < n and body[i] == "=":
            i += 1
            while i < n and body[i] in " \t":
                i += 1
            if i < n and body[i] == "[":
                end = _find_matching_delimiter(body, i, "[", "]")
                raw_val = body[i : end + 1]
                i = end + 1
            elif i < n and body[i] == "{":
                end = _find_matching_delimiter(body, i, "{", "}")
                raw_val = body[i : end + 1]
                i = end + 1
            else:
                start = i
                in_str = False
                while i < n:
                    ch = body[i]
                    if in_str:
                        if ch == "\\" and i + 1 < n:
                            i += 2
                            continue
                        if ch == '"':
                            in_str = False
                    else:
                        if ch == '"':
                            in_str = True
                        elif ch == "\n":
                            break
                    i += 1
                raw_val = body[start:i]
            parsed[key] = _parse_hcl_value(raw_val)
            continue

        # Nested block: key ["label"...] { ... }
        brace_idx = body.find("{", i)
        newline_idx = body.find("\n", i)
        if brace_idx != -1 and (newline_idx == -1 or brace_idx < newline_idx or '"' in body[i:brace_idx]):
            end = _find_matching_delimiter(body, brace_idx, "{", "}")
            nested_body = _parse_hcl_body(body[brace_idx + 1 : end])
            labels = re.findall(r'"([^"]*)"', body[i:brace_idx])
            if labels:
                nested_body["_labels"] = labels
            parsed["_blocks"].setdefault(key, []).append(nested_body)
            i = end + 1
        else:
            while i < n and body[i] != "\n":
                i += 1

    return parsed


def parse_terraform_blocks(tf_text: str) -> list[dict[str, Any]]:
    """Parse top-level Terraform blocks (resource, data, module, etc.) from HCL text."""
    clean = _strip_hcl_comments(tf_text)
    blocks: list[dict[str, Any]] = []
    i = 0
    n = len(clean)

    while i < n:
        while i < n and clean[i] in " \t\r\n":
            i += 1
        if i >= n:
            break

        match = _BLOCK_HEADER_RE.match(clean[i:])
        if not match:
            next_nl = clean.find("\n", i)
            i = n if next_nl == -1 else next_nl + 1
            continue

        block_kind = match.group(1)
        labels = re.findall(r'"([^"]*)"', match.group(2))
        open_brace = i + match.end() - 1
        close_brace = _find_matching_delimiter(clean, open_brace, "{", "}")
        body = _parse_hcl_body(clean[open_brace + 1 : close_brace])

        blocks.append(
            {
                "kind": block_kind,
                "type": labels[0] if len(labels) >= 1 else "",
                "name": labels[1] if len(labels) >= 2 else (labels[0] if labels else ""),
                "labels": labels,
                "body": body,
            }
        )
        i = close_brace + 1

    return blocks


def _as_bool(value: Any) -> bool | None:
    """Coerce boolean or string boolean values; return None if unset."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _as_int(value: Any) -> int | None:
    """Coerce integer or numeric string; return None if not numeric."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        return int(value.strip())
    return None


def _check_s3_bucket(
    *,
    bucket_name: str,
    acl: str | None,
    pab: dict[str, Any] | None,
    encrypted: bool | None,
    policy: Any,
    source_file: str,
    findings: list[Finding],
) -> None:
    """Evaluate S3 public exposure and encryption posture for a single bucket."""
    issues: list[str] = []
    if acl and acl.strip().lower() in PUBLIC_ACLS:
        issues.append(f"public ACL '{acl}'")

    if pab is None:
        issues.append("missing PublicAccessBlock configuration (block_public_acls)")
    else:
        pab_flags = (
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets",
        )
        disabled = [flag for flag in pab_flags if _as_bool(pab.get(flag)) is not True]
        if disabled:
            issues.append("PublicAccessBlock disabled/missing for: " + ", ".join(disabled))

    if isinstance(policy, dict):
        for stmt in ensure_list(policy.get("Statement")):
            if (
                isinstance(stmt, dict)
                and str(stmt.get("Effect", "")).lower() == "allow"
                and (stmt.get("Principal") == "*" or stmt.get("Principal") == {"AWS": "*"})
                and not stmt.get("Condition")
            ):
                issues.append("bucket policy grants unrestricted Principal '*'")

    if issues:
        findings.append(
            Finding(
                rule_id="INFRA-001",
                title="Public S3 Bucket Exposure Risk",
                severity=Severity.CRITICAL if acl == "public-read-write" else Severity.HIGH,
                resource=f"s3:{bucket_name}",
                source_file=source_file,
                description=f"S3 bucket '{bucket_name}' has public exposure risks: {'; '.join(issues)}.",
                remediation=(
                    "Set bucket ACL to 'private', enable all four S3 Public Access Block "
                    "settings (block_public_acls, block_public_policy, ignore_public_acls, "
                    "restrict_public_buckets = true), and restrict bucket policies."
                ),
                evidence={"bucket": bucket_name, "issues": issues},
            )
        )

    if encrypted is not True:
        findings.append(
            Finding(
                rule_id="INFRA-002",
                title="Unencrypted Storage Resource",
                severity=Severity.HIGH,
                resource=f"s3:{bucket_name}",
                source_file=source_file,
                description=f"S3 bucket '{bucket_name}' does not have server-side encryption enabled.",
                remediation=(
                    "Configure default server-side encryption (SSE-KMS or AES256) via "
                    "aws_s3_bucket_server_side_encryption_configuration."
                ),
                evidence={"resource_type": "s3_bucket", "encrypted": encrypted},
            )
        )


def _check_storage_encryption(
    *,
    resource_label: str,
    resource_type: str,
    encrypted: bool | None,
    source_file: str,
    findings: list[Finding],
) -> None:
    """Flag EBS volumes or RDS instances missing encryption at rest."""
    if encrypted is not True:
        findings.append(
            Finding(
                rule_id="INFRA-002",
                title="Unencrypted Storage Resource",
                severity=Severity.HIGH,
                resource=resource_label,
                source_file=source_file,
                description=f"{resource_type} '{resource_label}' is not encrypted at rest.",
                remediation=(
                    f"Enable encryption at rest on {resource_type} "
                    "(encrypted = true / storage_encrypted = true with a KMS CMK)."
                ),
                evidence={"resource_type": resource_type, "encrypted": encrypted},
            )
        )


def _check_sg_ingress_rule(
    *,
    sg_label: str,
    rule: dict[str, Any],
    source_file: str,
    findings: list[Finding],
) -> None:
    """Evaluate a Security Group ingress rule for 0.0.0.0/0 or ::/0 on sensitive/all ports."""
    cidrs = [
        str(c).strip()
        for c in (
            ensure_list(rule.get("cidr_blocks"))
            + ensure_list(rule.get("ipv6_cidr_blocks"))
            + ensure_list(rule.get("cidr"))
        )
    ]
    exposed_cidrs = [c for c in cidrs if c in PUBLIC_CIDRS]
    if not exposed_cidrs:
        return

    from_port = _as_int(rule.get("from_port"))
    to_port = _as_int(rule.get("to_port"))
    protocol = str(rule.get("protocol", "")).strip().lower()

    all_ports = (
        protocol in {"-1", "all", "*"}
        or from_port == -1
        or to_port == -1
        or (from_port == 0 and to_port == 65535)
    )

    matched_ports: list[str] = []
    if not all_ports and from_port is not None:
        effective_to = to_port if to_port is not None else from_port
        low, high = min(from_port, effective_to), max(from_port, effective_to)
        for port, service in SENSITIVE_PORTS.items():
            if low <= port <= high:
                matched_ports.append(f"{port}/{service}")

    if all_ports or matched_ports:
        port_desc = "ALL PORTS (-1)" if all_ports else ", ".join(matched_ports)
        findings.append(
            Finding(
                rule_id="INFRA-003",
                title="Security Group Unrestricted Ingress on Sensitive Port(s)",
                severity=Severity.CRITICAL if all_ports else Severity.HIGH,
                resource=sg_label,
                source_file=source_file,
                description=(
                    f"Security group '{sg_label}' allows unrestricted ingress from "
                    f"{', '.join(exposed_cidrs)} to {port_desc}."
                ),
                remediation=(
                    "Restrict ingress CIDR blocks to trusted corporate/VPN IP ranges "
                    "or Security Group references; remove 0.0.0.0/0 and ::/0 rules."
                ),
                evidence={
                    "cidrs": exposed_cidrs,
                    "from_port": from_port,
                    "to_port": to_port,
                    "protocol": protocol,
                    "exposed_ports": port_desc,
                },
            )
        )


def _check_rds_backups(
    *,
    db_label: str,
    retention_period: int | None,
    backups_enabled: bool | None,
    source_file: str,
    findings: list[Finding],
) -> None:
    """Flag RDS instances with disabled or zero-day automated backups."""
    if backups_enabled is False or retention_period is None or retention_period <= 0:
        findings.append(
            Finding(
                rule_id="INFRA-005",
                title="Disabled Automated Backups on RDS Instance",
                severity=Severity.MEDIUM,
                resource=db_label,
                source_file=source_file,
                description=(
                    f"RDS instance '{db_label}' has automated backups disabled "
                    f"(backup_retention_period={retention_period})."
                ),
                remediation=(
                    "Set backup_retention_period to at least 7 days (or >= 1 day) "
                    "and enable automated snapshots."
                ),
                evidence={
                    "backup_retention_period": retention_period,
                    "backups_enabled": backups_enabled,
                },
            )
        )


def audit_infra_snapshot_dict(
    snapshot: dict[str, Any],
    source_file: str = "<memory>",
) -> list[Finding]:
    """Audit a cloud infrastructure JSON/YAML snapshot dictionary."""
    findings: list[Finding] = []

    # 1 & 2. S3 buckets
    for idx, bucket in enumerate(ensure_list(snapshot.get("s3_buckets"))):
        if not isinstance(bucket, dict):
            continue
        name = str(bucket.get("name") or bucket.get("id") or f"bucket[{idx}]")
        pab = bucket.get("public_access_block")
        if pab is not None and not isinstance(pab, dict):
            pab = None
        enc_val = _as_bool(bucket.get("encrypted"))
        if enc_val is None and isinstance(bucket.get("encryption"), dict):
            enc_val = _as_bool(bucket["encryption"].get("enabled"))
        _check_s3_bucket(
            bucket_name=name,
            acl=bucket.get("acl"),
            pab=pab,
            encrypted=enc_val,
            policy=bucket.get("policy"),
            source_file=source_file,
            findings=findings,
        )

    # 2. EBS / storage volumes
    volumes = ensure_list(snapshot.get("ebs_volumes")) + ensure_list(
        snapshot.get("storage_volumes")
    )
    for idx, vol in enumerate(volumes):
        if not isinstance(vol, dict):
            continue
        vol_id = str(vol.get("id") or vol.get("name") or f"volume[{idx}]")
        _check_storage_encryption(
            resource_label=f"ebs:{vol_id}",
            resource_type="EBS volume",
            encrypted=_as_bool(vol.get("encrypted")),
            source_file=source_file,
            findings=findings,
        )

    # 2 & 5. RDS instances
    for idx, db in enumerate(ensure_list(snapshot.get("rds_instances"))):
        if not isinstance(db, dict):
            continue
        db_id = str(db.get("id") or db.get("identifier") or db.get("name") or f"rds[{idx}]")
        _check_storage_encryption(
            resource_label=f"rds:{db_id}",
            resource_type="RDS instance",
            encrypted=_as_bool(db.get("storage_encrypted")),
            source_file=source_file,
            findings=findings,
        )
        _check_rds_backups(
            db_label=f"rds:{db_id}",
            retention_period=_as_int(db.get("backup_retention_period")),
            backups_enabled=_as_bool(db.get("backups_enabled")),
            source_file=source_file,
            findings=findings,
        )

    # 3. Security groups
    for idx, sg in enumerate(ensure_list(snapshot.get("security_groups"))):
        if not isinstance(sg, dict):
            continue
        sg_id = str(sg.get("name") or sg.get("id") or f"sg[{idx}]")
        rules = ensure_list(sg.get("ingress")) + ensure_list(sg.get("ingress_rules"))
        for rule in rules:
            if isinstance(rule, dict):
                _check_sg_ingress_rule(
                    sg_label=f"sg:{sg_id}",
                    rule=rule,
                    source_file=source_file,
                    findings=findings,
                )

    # 4. CloudTrail & VPC flow logging
    trails = ensure_list(snapshot.get("cloudtrail")) + ensure_list(
        snapshot.get("cloudtrails")
    )
    if not trails:
        findings.append(
            Finding(
                rule_id="INFRA-004",
                title="Missing CloudTrail Audit Logging",
                severity=Severity.HIGH,
                resource="account:cloudtrail",
                source_file=source_file,
                description="No CloudTrail configuration was found in the cloud snapshot.",
                remediation=(
                    "Enable a multi-region AWS CloudTrail with log file validation "
                    "and encrypted S3 delivery."
                ),
                evidence={"cloudtrail_count": 0},
            )
        )
    else:
        for idx, trail in enumerate(trails):
            if not isinstance(trail, dict):
                continue
            trail_name = str(trail.get("name") or f"trail[{idx}]")
            is_logging = _as_bool(trail.get("is_logging"))
            if is_logging is None:
                is_logging = _as_bool(trail.get("enabled"))
            if is_logging is None:
                is_logging = _as_bool(trail.get("enable_logging"))
            if is_logging is not True:
                findings.append(
                    Finding(
                        rule_id="INFRA-004",
                        title="CloudTrail Logging Disabled",
                        severity=Severity.HIGH,
                        resource=f"cloudtrail:{trail_name}",
                        source_file=source_file,
                        description=f"CloudTrail '{trail_name}' does not have active logging enabled.",
                        remediation="Set is_logging / enable_logging = true on the CloudTrail.",
                        evidence={"trail": trail_name, "is_logging": is_logging},
                    )
                )

    vpcs = ensure_list(snapshot.get("vpcs"))
    flow_logs = ensure_list(snapshot.get("vpc_flow_logs"))
    flow_vpc_ids = {
        str(fl.get("vpc_id"))
        for fl in flow_logs
        if isinstance(fl, dict) and fl.get("vpc_id")
    }
    for idx, vpc in enumerate(vpcs):
        if not isinstance(vpc, dict):
            continue
        vpc_id = str(vpc.get("id") or vpc.get("name") or f"vpc[{idx}]")
        flow_enabled = _as_bool(vpc.get("flow_logs_enabled"))
        if flow_enabled is not True and vpc_id not in flow_vpc_ids:
            findings.append(
                Finding(
                    rule_id="INFRA-004",
                    title="Missing VPC Flow Logging",
                    severity=Severity.MEDIUM,
                    resource=f"vpc:{vpc_id}",
                    source_file=source_file,
                    description=f"VPC '{vpc_id}' does not have VPC Flow Logs enabled.",
                    remediation="Attach an aws_flow_log resource sending traffic logs to CloudWatch or S3.",
                    evidence={"vpc_id": vpc_id, "flow_logs_enabled": flow_enabled},
                )
            )

    return findings


def _matches_tf_bucket(ref: Any, tf_name: str, bucket_attr: str) -> bool:
    """Match Terraform bucket reference like aws_s3_bucket.name.id or literal bucket name."""
    if not isinstance(ref, str):
        return False
    ref_clean = ref.strip()
    return (
        f"aws_s3_bucket.{tf_name}." in ref_clean
        or ref_clean == bucket_attr
        or ref_clean == tf_name
    )


def audit_terraform_text(
    tf_text: str,
    source_file: str = "<memory.tf>",
) -> list[Finding]:
    """Audit Terraform HCL configuration text for CSPM misconfigurations."""
    blocks = parse_terraform_blocks(tf_text)
    resources = [b for b in blocks if b["kind"] == "resource"]
    findings: list[Finding] = []

    by_type: dict[str, list[dict[str, Any]]] = {}
    for res in resources:
        by_type.setdefault(res["type"], []).append(res)

    # Collect standalone S3 companion resources
    pab_resources = by_type.get("aws_s3_bucket_public_access_block", [])
    acl_resources = by_type.get("aws_s3_bucket_acl", [])
    sse_resources = by_type.get("aws_s3_bucket_server_side_encryption_configuration", [])

    # 1 & 2. S3 buckets
    for bucket_res in by_type.get("aws_s3_bucket", []):
        tf_name = bucket_res["name"]
        body = bucket_res["body"]
        bucket_id = str(body.get("bucket") or tf_name)

        acl = body.get("acl")
        for acl_res in acl_resources:
            if _matches_tf_bucket(acl_res["body"].get("bucket"), tf_name, bucket_id):
                acl = acl_res["body"].get("acl") or acl

        pab_dict: dict[str, Any] | None = None
        for pab_res in pab_resources:
            if _matches_tf_bucket(pab_res["body"].get("bucket"), tf_name, bucket_id):
                pab_dict = pab_res["body"]
                break

        has_inline_sse = bool(body["_blocks"].get("server_side_encryption_configuration"))
        has_linked_sse = any(
            _matches_tf_bucket(sse["body"].get("bucket"), tf_name, bucket_id)
            for sse in sse_resources
        )
        encrypted = True if (has_inline_sse or has_linked_sse) else False

        _check_s3_bucket(
            bucket_name=f"{tf_name} ({bucket_id})" if bucket_id != tf_name else tf_name,
            acl=str(acl) if acl is not None else None,
            pab=pab_dict,
            encrypted=encrypted,
            policy=None,
            source_file=source_file,
            findings=findings,
        )

    # Catch standalone aws_s3_bucket_acl without inline aws_s3_bucket in same file
    known_buckets = {b["name"] for b in by_type.get("aws_s3_bucket", [])}
    for acl_res in acl_resources:
        bucket_ref = str(acl_res["body"].get("bucket") or acl_res["name"])
        if not any(f"aws_s3_bucket.{kb}." in bucket_ref for kb in known_buckets):
            acl_val = str(acl_res["body"].get("acl") or "")
            if acl_val.lower() in PUBLIC_ACLS:
                findings.append(
                    Finding(
                        rule_id="INFRA-001",
                        title="Public S3 Bucket ACL Configured",
                        severity=Severity.CRITICAL if acl_val.lower() == "public-read-write" else Severity.HIGH,
                        resource=f"aws_s3_bucket_acl.{acl_res['name']}",
                        source_file=source_file,
                        description=f"S3 bucket ACL resource grants '{acl_val}'.",
                        remediation="Set acl = \"private\" and enforce Public Access Block.",
                        evidence={"acl": acl_val},
                    )
                )

    # 2. EBS Volumes
    for ebs in by_type.get("aws_ebs_volume", []):
        _check_storage_encryption(
            resource_label=f"aws_ebs_volume.{ebs['name']}",
            resource_type="EBS volume",
            encrypted=_as_bool(ebs["body"].get("encrypted")),
            source_file=source_file,
            findings=findings,
        )

    # 2 & 5. RDS Instances
    for rds in by_type.get("aws_db_instance", []) + by_type.get("aws_rds_instance", []):
        label = f"{rds['type']}.{rds['name']}"
        body = rds["body"]
        _check_storage_encryption(
            resource_label=label,
            resource_type="RDS instance",
            encrypted=_as_bool(body.get("storage_encrypted")),
            source_file=source_file,
            findings=findings,
        )
        _check_rds_backups(
            db_label=label,
            retention_period=_as_int(body.get("backup_retention_period")),
            backups_enabled=None,
            source_file=source_file,
            findings=findings,
        )

    # 3. Security Groups & standalone rules
    for sg in by_type.get("aws_security_group", []):
        sg_label = f"aws_security_group.{sg['name']}"
        for rule in sg["body"]["_blocks"].get("ingress", []):
            _check_sg_ingress_rule(
                sg_label=sg_label,
                rule=rule,
                source_file=source_file,
                findings=findings,
            )

    for sg_rule in by_type.get("aws_security_group_rule", []):
        body = sg_rule["body"]
        if str(body.get("type", "")).strip().lower() == "ingress":
            _check_sg_ingress_rule(
                sg_label=f"aws_security_group_rule.{sg_rule['name']}",
                rule=body,
                source_file=source_file,
                findings=findings,
            )

    # 4. CloudTrail & VPC Flow Logs
    trails = by_type.get("aws_cloudtrail", [])
    vpcs = by_type.get("aws_vpc", [])
    flow_logs = by_type.get("aws_flow_log", [])

    for trail in trails:
        body = trail["body"]
        enable_logging = _as_bool(body.get("enable_logging"))
        if enable_logging is False:
            findings.append(
                Finding(
                    rule_id="INFRA-004",
                    title="CloudTrail Logging Disabled",
                    severity=Severity.HIGH,
                    resource=f"aws_cloudtrail.{trail['name']}",
                    source_file=source_file,
                    description=f"CloudTrail '{trail['name']}' explicitly sets enable_logging = false.",
                    remediation="Set enable_logging = true and enable_log_file_validation = true.",
                    evidence={"enable_logging": False},
                )
            )

    if resources and not trails:
        findings.append(
            Finding(
                rule_id="INFRA-004",
                title="Missing CloudTrail Audit Logging",
                severity=Severity.HIGH,
                resource="terraform:aws_cloudtrail",
                source_file=source_file,
                description="Terraform configuration defines AWS resources without an aws_cloudtrail resource.",
                remediation="Define a multi-region aws_cloudtrail resource with log file validation enabled.",
                evidence={"cloudtrail_resources": 0},
            )
        )

    for vpc in vpcs:
        vpc_name = vpc["name"]
        has_flow_log = any(
            f"aws_vpc.{vpc_name}." in str(fl["body"].get("vpc_id", ""))
            for fl in flow_logs
        )
        if not has_flow_log:
            findings.append(
                Finding(
                    rule_id="INFRA-004",
                    title="Missing VPC Flow Logging",
                    severity=Severity.MEDIUM,
                    resource=f"aws_vpc.{vpc_name}",
                    source_file=source_file,
                    description=f"VPC 'aws_vpc.{vpc_name}' has no matching aws_flow_log resource.",
                    remediation="Add an aws_flow_log resource referencing aws_vpc.<name>.id.",
                    evidence={"vpc": vpc_name},
                )
            )

    return findings


def audit_infra_file(file_path: str | Path) -> list[Finding]:
    """Audit a Terraform (.tf) or infrastructure snapshot (.json/.yaml/.yml) file."""
    path = Path(file_path)
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8")

    if suffix == ".tf":
        return audit_terraform_text(text, source_file=str(path))
    if suffix == ".json":
        raw = json.loads(text)
        if not is_infra_snapshot(raw):
            return []
        return audit_infra_snapshot_dict(raw, source_file=str(path))
    if suffix in {".yaml", ".yml"}:
        raw = yaml.safe_load(text)
        if not is_infra_snapshot(raw):
            return []
        return audit_infra_snapshot_dict(raw, source_file=str(path))
    return []
