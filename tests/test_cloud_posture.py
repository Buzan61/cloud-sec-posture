"""Comprehensive tests for cloud_posture CSPM & IAM Policy Auditor."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_posture import (
    Finding,
    Severity,
    audit_iam_policy_dict,
    audit_iam_policy_file,
    audit_infra_file,
    audit_infra_snapshot_dict,
    audit_terraform_text,
    build_scan_report,
    calculate_posture_score,
    generate_json_report,
    generate_markdown_report,
    scan_path,
)
from cloud_posture.cli import main
from cloud_posture.reporter import CIS_BENCHMARK_MAP, get_posture_rating

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = PROJECT_ROOT / "samples"


# ---------------------------------------------------------------------------
# IAM Policy Auditor Tests
# ---------------------------------------------------------------------------


def test_iam_full_admin_wildcard() -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AdminAll",
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*",
            }
        ],
    }
    findings = audit_iam_policy_dict(policy, source_file="admin.json")
    rule_ids = {f.rule_id for f in findings}
    assert "IAM-001" in rule_ids
    assert "IAM-003" in rule_ids
    admin_finding = next(f for f in findings if f.rule_id == "IAM-001")
    assert admin_finding.severity == Severity.CRITICAL


@pytest.mark.parametrize(
    "action,resource",
    [
        ("iam:PassRole", "*"),
        ("iam:CreatePolicyVersion", "arn:aws:iam::123456789012:policy/DevPolicy"),
        ("iam:AttachUserPolicy", "*"),
        ("sts:AssumeRole", "*"),
    ],
)
def test_iam_privilege_escalation_vectors(action: str, resource: str) -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": action,
                "Resource": resource,
            }
        ],
    }
    findings = audit_iam_policy_dict(policy)
    rule_ids = {f.rule_id for f in findings}
    assert "IAM-002" in rule_ids


def test_iam_mfa_condition_enforced_prevents_iam_003() -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kms:DisableKey", "s3:DeleteBucket"],
                "Resource": "arn:aws:s3:::prod-bucket",
                "Condition": {
                    "Bool": {"aws:MultiFactorAuthPresent": "true"}
                },
            }
        ],
    }
    findings = audit_iam_policy_dict(policy)
    assert all(f.rule_id != "IAM-003" for f in findings)


def test_iam_wildcard_principal_without_and_with_condition() -> None:
    risky_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    risky_findings = audit_iam_policy_dict(risky_trust)
    assert any(f.rule_id == "IAM-004" for f in risky_findings)

    constrained_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:PrincipalOrgID": "o-synthetic123"}
                },
            }
        ],
    }
    constrained_findings = audit_iam_policy_dict(constrained_trust)
    assert all(f.rule_id != "IAM-004" for f in constrained_findings)


def test_iam_deny_and_service_principal_do_not_false_positive() -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
        ],
    }
    findings = audit_iam_policy_dict(policy)
    assert findings == []


def test_sample_iam_policy_risky_triggers_all_iam_rules() -> None:
    findings = audit_iam_policy_file(SAMPLES_DIR / "iam_policy_risky.json")
    rule_ids = {f.rule_id for f in findings}
    assert {"IAM-001", "IAM-002", "IAM-003", "IAM-004"}.issubset(rule_ids)


# ---------------------------------------------------------------------------
# Infrastructure JSON / YAML Snapshot Tests
# ---------------------------------------------------------------------------


def test_infra_snapshot_public_s3_and_encryption() -> None:
    snapshot = {
        "s3_buckets": [
            {
                "name": "open-bucket",
                "acl": "public-read-write",
                "encrypted": False,
            }
        ],
        "ebs_volumes": [{"id": "vol-1", "encrypted": False}],
        "rds_instances": [
            {
                "id": "db-1",
                "storage_encrypted": False,
                "backup_retention_period": 0,
            }
        ],
        "cloudtrail": [{"name": "t1", "is_logging": True}],
    }
    findings = audit_infra_snapshot_dict(snapshot)
    rule_ids = {f.rule_id for f in findings}
    assert {"INFRA-001", "INFRA-002", "INFRA-005"}.issubset(rule_ids)
    assert "INFRA-004" not in rule_ids


@pytest.mark.parametrize(
    "cidr_key,cidr_val,from_port,to_port,protocol",
    [
        ("cidr_blocks", ["0.0.0.0/0"], 22, 22, "tcp"),
        ("cidr_blocks", ["0.0.0.0/0"], 3389, 3389, "tcp"),
        ("cidr_blocks", ["0.0.0.0/0"], 3306, 3306, "tcp"),
        ("ipv6_cidr_blocks", ["::/0"], 5432, 5432, "tcp"),
        ("cidr_blocks", ["0.0.0.0/0"], 27017, 27017, "tcp"),
        ("cidr_blocks", ["0.0.0.0/0"], 6379, 6379, "tcp"),
        ("cidr_blocks", ["0.0.0.0/0"], 0, 0, "-1"),
        ("cidr_blocks", ["0.0.0.0/0"], 0, 1024, "tcp"),
    ],
)
def test_infra_sg_sensitive_and_all_ports_detection(
    cidr_key: str,
    cidr_val: list[str],
    from_port: int,
    to_port: int,
    protocol: str,
) -> None:
    snapshot = {
        "security_groups": [
            {
                "name": "test-sg",
                "ingress": [
                    {
                        "from_port": from_port,
                        "to_port": to_port,
                        "protocol": protocol,
                        cidr_key: cidr_val,
                    }
                ],
            }
        ],
        "cloudtrail": [{"name": "trail", "is_logging": True}],
    }
    findings = audit_infra_snapshot_dict(snapshot)
    assert any(f.rule_id == "INFRA-003" for f in findings)


def test_infra_compliant_snapshot_has_zero_findings() -> None:
    snapshot = {
        "s3_buckets": [
            {
                "name": "secure-bucket",
                "acl": "private",
                "encrypted": True,
                "public_access_block": {
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": True,
                },
            }
        ],
        "ebs_volumes": [{"id": "vol-secure", "encrypted": True}],
        "rds_instances": [
            {
                "id": "db-secure",
                "storage_encrypted": True,
                "backup_retention_period": 7,
            }
        ],
        "security_groups": [
            {
                "name": "https-only",
                "ingress": [
                    {
                        "from_port": 443,
                        "to_port": 443,
                        "protocol": "tcp",
                        "cidr_blocks": ["0.0.0.0/0"],
                    }
                ],
            }
        ],
        "cloudtrail": [{"name": "org-trail", "is_logging": True}],
        "vpcs": [{"id": "vpc-1", "flow_logs_enabled": True}],
    }
    findings = audit_infra_snapshot_dict(snapshot)
    assert findings == []


def test_infra_yaml_snapshot_support(tmp_path: Path) -> None:
    yaml_file = tmp_path / "infra.yaml"
    yaml_file.write_text(
        "ebs_volumes:\n"
        "  - id: vol-yaml-1\n"
        "    encrypted: false\n"
        "cloudtrail:\n"
        "  - name: org\n"
        "    is_logging: true\n",
        encoding="utf-8",
    )
    findings = audit_infra_file(yaml_file)
    assert len(findings) == 1
    assert findings[0].rule_id == "INFRA-002"


def test_sample_cloud_snapshot_triggers_all_infra_rules() -> None:
    findings = audit_infra_file(SAMPLES_DIR / "cloud_snapshot.json")
    rule_ids = {f.rule_id for f in findings}
    assert {
        "INFRA-001",
        "INFRA-002",
        "INFRA-003",
        "INFRA-004",
        "INFRA-005",
    }.issubset(rule_ids)


# ---------------------------------------------------------------------------
# Terraform (.tf) Parser & Auditor Tests
# ---------------------------------------------------------------------------


def test_terraform_compliant_config_passes() -> None:
    tf_text = """
    # Compliant Terraform setup
    resource "aws_vpc" "prod" {
      cidr_block = "10.10.0.0/16"
    }

    resource "aws_flow_log" "prod_flow" {
      vpc_id       = aws_vpc.prod.id
      traffic_type = "ALL"
    }

    resource "aws_cloudtrail" "org" {
      name           = "org-trail"
      enable_logging = true
    }

    resource "aws_s3_bucket" "logs" {
      bucket = "secure-logs"
      acl    = "private"
    }

    resource "aws_s3_bucket_public_access_block" "logs_pab" {
      bucket                  = aws_s3_bucket.logs.id
      block_public_acls       = true
      block_public_policy     = true
      ignore_public_acls      = true
      restrict_public_buckets = true
    }

    resource "aws_s3_bucket_server_side_encryption_configuration" "logs_sse" {
      bucket = aws_s3_bucket.logs.id
      rule {
        apply_server_side_encryption_by_default {
          sse_algorithm = "AES256"
        }
      }
    }

    resource "aws_ebs_volume" "app" {
      availability_zone = "us-east-1a"
      size              = 20
      encrypted         = true
    }

    resource "aws_db_instance" "db" {
      identifier              = "prod-db"
      storage_encrypted       = true
      backup_retention_period = 14
    }

    resource "aws_security_group" "internal" {
      name = "internal-sg"
      ingress {
        from_port   = 22
        to_port     = 22
        protocol    = "tcp"
        cidr_blocks = ["10.10.0.0/16"] // internal only
      }
    }
    """
    findings = audit_terraform_text(tf_text, source_file="compliant.tf")
    assert findings == []


def test_terraform_security_group_rule_and_comments_preserved() -> None:
    tf_text = """
    /* Multi-line comment */
    resource "aws_cloudtrail" "main" {
      name           = "main-trail"
      enable_logging = true
    }

    resource "aws_security_group_rule" "open_mongo" {
      type              = "ingress"
      from_port         = 27017
      to_port           = 27017
      protocol          = "tcp"
      cidr_blocks       = ["0.0.0.0/0"] # inline comment after string
      security_group_id = "sg-123"
    }
    """
    findings = audit_terraform_text(tf_text, source_file="rules.tf")
    assert len(findings) == 1
    assert findings[0].rule_id == "INFRA-003"
    assert "27017/MongoDB" in findings[0].description


def test_sample_terraform_triggers_all_infra_rules() -> None:
    findings = audit_infra_file(SAMPLES_DIR / "main.tf")
    rule_ids = {f.rule_id for f in findings}
    assert {
        "INFRA-001",
        "INFRA-002",
        "INFRA-003",
        "INFRA-004",
        "INFRA-005",
    }.issubset(rule_ids)


# ---------------------------------------------------------------------------
# Reporter, CIS Mapping & Posture Score Tests
# ---------------------------------------------------------------------------


def test_reporter_cis_mapping_score_and_formats() -> None:
    raw_findings = [
        Finding(
            rule_id="IAM-001",
            title="Full Admin",
            severity=Severity.CRITICAL,
            resource="policy/admin",
            source_file="admin.json",
            description="Wildcard admin.",
            remediation="Restrict actions.",
        ),
        Finding(
            rule_id="INFRA-003",
            title="Open SSH",
            severity=Severity.HIGH,
            resource="sg-1",
            source_file="main.tf",
            description="SSH open.",
            remediation="Restrict CIDR.",
        ),
    ]
    report = build_scan_report(
        target="samples/",
        scanned_files=["admin.json", "main.tf"],
        findings=raw_findings,
    )
    # 100 - 20 (CRITICAL) - 12 (HIGH) = 68
    assert report.posture_score == 68
    assert report.posture_rating == "MODERATE_RISK"
    assert report.findings[0].cis_benchmark == CIS_BENCHMARK_MAP["IAM-001"][0]
    assert report.findings[1].cis_benchmark == CIS_BENCHMARK_MAP["INFRA-003"][0]

    json_out = json.loads(generate_json_report(report))
    assert json_out["posture_score"] == 68
    assert json_out["total_findings"] == 2
    assert "remediation_example" in json_out["findings"][0]

    md_out = generate_markdown_report(report)
    assert "# Cloud Security Posture & IAM Audit Report" in md_out
    assert "CIS-1.16" in md_out
    assert "**Remediation Example:**" in md_out


def test_posture_score_clamping_and_ratings() -> None:
    many_critical = [
        Finding(
            rule_id="IAM-001",
            title="Crit",
            severity=Severity.CRITICAL,
            resource=f"r-{i}",
            source_file="f.json",
            description="d",
            remediation="r",
        )
        for i in range(10)
    ]
    assert calculate_posture_score(many_critical) == 0
    assert calculate_posture_score([]) == 100
    assert get_posture_rating(100) == "STRONG"
    assert get_posture_rating(50) == "HIGH_RISK"
    assert get_posture_rating(10) == "CRITICAL_RISK"


# ---------------------------------------------------------------------------
# End-to-End Scanner & CLI Tests
# ---------------------------------------------------------------------------


def test_scan_path_directory_and_cli_outputs(tmp_path: Path) -> None:
    report = scan_path(SAMPLES_DIR)
    assert len(report.scanned_files) == 3
    assert len(report.findings) >= 10

    out_base = tmp_path / "out" / "cspm_audit"
    exit_code = main(
        ["scan", str(SAMPLES_DIR), "--format", "both", "--output", str(out_base)]
    )
    assert exit_code == 0

    json_path = out_base.with_suffix(".json")
    md_path = out_base.with_suffix(".md")
    assert json_path.is_file()
    assert md_path.is_file()

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["total_findings"] == len(report.findings)
    assert "CIS Benchmark Summary" in md_path.read_text(encoding="utf-8")


def test_cli_error_handling_and_module_entrypoint(tmp_path: Path) -> None:
    assert main(["scan", str(tmp_path / "missing")]) == 2

    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{invalid json", encoding="utf-8")
    assert main(["scan", str(bad_json)]) == 2

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "cloud_posture",
            "scan",
            str(SAMPLES_DIR),
            "--format",
            "json",
        ],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["total_findings"] > 0
    assert 0 <= payload["posture_score"] <= 100
