"""Cloud Security Posture Management (CSPM) & IAM Policy Auditor."""

from __future__ import annotations

from cloud_posture.cli import scan_path
from cloud_posture.iam_audit import audit_iam_policy_dict, audit_iam_policy_file
from cloud_posture.infra_audit import (
    audit_infra_file,
    audit_infra_snapshot_dict,
    audit_terraform_text,
)
from cloud_posture.models import Finding, ScanReport, Severity
from cloud_posture.reporter import (
    build_scan_report,
    calculate_posture_score,
    generate_json_report,
    generate_markdown_report,
)

__version__ = "1.0.0"

__all__ = [
    "Finding",
    "ScanReport",
    "Severity",
    "audit_iam_policy_dict",
    "audit_iam_policy_file",
    "audit_infra_file",
    "audit_infra_snapshot_dict",
    "audit_terraform_text",
    "build_scan_report",
    "calculate_posture_score",
    "generate_json_report",
    "generate_markdown_report",
    "scan_path",
]
