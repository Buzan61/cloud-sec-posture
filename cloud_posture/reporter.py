"""CIS Benchmark mapping, posture scoring, and JSON/Markdown report generation."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

from cloud_posture.models import Finding, ScanReport, Severity

SEVERITY_PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 20,
    Severity.HIGH: 12,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

CIS_BENCHMARK_MAP: dict[str, tuple[str, str]] = {
    "IAM-001": (
        "CIS-1.16",
        "Ensure IAM policies that allow full '*:*' administrative privileges are not attached",
    ),
    "IAM-002": (
        "CIS-1.16 / CIS-1.22",
        "Ensure IAM privilege escalation vectors (PassRole, PolicyVersion, AttachPolicy, AssumeRole *) are restricted",
    ),
    "IAM-003": (
        "CIS-1.10 / CIS-1.11",
        "Ensure multi-factor authentication (MFA) is enforced for sensitive IAM operations",
    ),
    "IAM-004": (
        "CIS-1.15 / CIS-1.22",
        "Ensure trust and resource policies do not grant unrestricted Principal '*' access",
    ),
    "INFRA-001": (
        "CIS-2.1.4",
        "Ensure S3 buckets are configured with Block Public Access and private ACLs",
    ),
    "INFRA-002": (
        "CIS-2.1.1 / CIS-2.2.1 / CIS-2.3.1",
        "Ensure EBS volumes, S3 buckets, and RDS instances are encrypted at rest",
    ),
    "INFRA-003": (
        "CIS-5.2 / CIS-5.3",
        "Ensure no Security Groups allow ingress from 0.0.0.0/0 or ::/0 to sensitive ports",
    ),
    "INFRA-004": (
        "CIS-3.1 / CIS-3.9",
        "Ensure CloudTrail and VPC Flow Logging are enabled across regions and VPCs",
    ),
    "INFRA-005": (
        "CIS-2.3.3",
        "Ensure automated backups are enabled on RDS instances with positive retention",
    ),
}

REMEDIATION_EXAMPLES: dict[str, str] = {
    "IAM-001": (
        "```json\n"
        "{\n"
        '  "Effect": "Allow",\n'
        '  "Action": ["s3:GetObject", "s3:PutObject"],\n'
        '  "Resource": "arn:aws:s3:::app-artifacts-prod/*"\n'
        "}\n"
        "```"
    ),
    "IAM-002": (
        "```json\n"
        "{\n"
        '  "Effect": "Allow",\n'
        '  "Action": "iam:PassRole",\n'
        '  "Resource": "arn:aws:iam::123456789012:role/AppExecutionRole",\n'
        '  "Condition": {\n'
        '    "StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}\n'
        "  }\n"
        "}\n"
        "```"
    ),
    "IAM-003": (
        "```json\n"
        '"Condition": {\n'
        '  "Bool": {"aws:MultiFactorAuthPresent": "true"}\n'
        "}\n"
        "```"
    ),
    "IAM-004": (
        "```json\n"
        '{\n'
        '  "Effect": "Allow",\n'
        '  "Principal": {"AWS": "arn:aws:iam::123456789012:root"},\n'
        '  "Action": "sts:AssumeRole",\n'
        '  "Condition": {\n'
        '    "StringEquals": {"aws:PrincipalOrgID": "o-xxxxxxxxxx"}\n'
        "  }\n"
        "}\n"
        "```"
    ),
    "INFRA-001": (
        "```hcl\n"
        'resource "aws_s3_bucket_public_access_block" "this" {\n'
        "  bucket                  = aws_s3_bucket.this.id\n"
        "  block_public_acls       = true\n"
        "  block_public_policy     = true\n"
        "  ignore_public_acls      = true\n"
        "  restrict_public_buckets = true\n"
        "}\n"
        "```"
    ),
    "INFRA-002": (
        "```hcl\n"
        'resource "aws_ebs_volume" "secure" {\n'
        '  availability_zone = "us-east-1a"\n'
        "  size              = 50\n"
        "  encrypted         = true\n"
        "}\n"
        "```"
    ),
    "INFRA-003": (
        "```hcl\n"
        "ingress {\n"
        "  from_port   = 22\n"
        "  to_port     = 22\n"
        '  protocol    = "tcp"\n'
        '  cidr_blocks = ["10.20.0.0/16"]\n'
        "}\n"
        "```"
    ),
    "INFRA-004": (
        "```hcl\n"
        'resource "aws_cloudtrail" "org_trail" {\n'
        '  name                       = "org-audit-trail"\n'
        "  s3_bucket_name             = aws_s3_bucket.audit_logs.id\n"
        "  is_multi_region_trail      = true\n"
        "  enable_logging             = true\n"
        "  enable_log_file_validation = true\n"
        "}\n"
        "```"
    ),
    "INFRA-005": (
        "```hcl\n"
        'resource "aws_db_instance" "prod" {\n'
        "  storage_encrypted       = true\n"
        "  backup_retention_period = 14\n"
        "}\n"
        "```"
    ),
}


def enrich_findings_with_cis(findings: list[Finding]) -> list[Finding]:
    """Attach CIS Benchmark IDs and titles to findings and sort by severity."""
    enriched: list[Finding] = []
    for finding in findings:
        cis_id, cis_title = CIS_BENCHMARK_MAP.get(
            finding.rule_id, ("CIS-UNMAPPED", "General Cloud Security Best Practice")
        )
        enriched.append(
            replace(
                finding,
                cis_benchmark=finding.cis_benchmark or cis_id,
                cis_title=finding.cis_title or cis_title,
            )
        )
    enriched.sort(key=lambda f: (f.severity.rank, f.rule_id, f.resource))
    return enriched


def calculate_posture_score(findings: list[Finding]) -> int:
    """Calculate a 0-100 security posture score using severity-weighted deductions."""
    total_penalty = sum(SEVERITY_PENALTIES.get(f.severity, 0) for f in findings)
    return max(0, min(100, 100 - total_penalty))


def get_posture_rating(score: int) -> str:
    """Return a human-readable posture rating tier for a 0-100 score."""
    if score >= 85:
        return "STRONG"
    if score >= 65:
        return "MODERATE_RISK"
    if score >= 40:
        return "HIGH_RISK"
    return "CRITICAL_RISK"


def build_scan_report(
    *,
    target: str,
    scanned_files: list[str],
    findings: list[Finding],
) -> ScanReport:
    """Build a complete ScanReport with CIS mappings, counts, and posture score."""
    enriched = enrich_findings_with_cis(findings)
    score = calculate_posture_score(enriched)
    rating = get_posture_rating(score)

    severity_counts: dict[str, int] = {sev.value: 0 for sev in Severity}
    cis_summary: dict[str, int] = {}
    for finding in enriched:
        severity_counts[finding.severity.value] += 1
        cis_summary[finding.cis_benchmark] = cis_summary.get(finding.cis_benchmark, 0) + 1

    return ScanReport(
        target=target,
        scanned_files=scanned_files,
        findings=enriched,
        posture_score=score,
        posture_rating=rating,
        severity_counts=severity_counts,
        cis_summary=cis_summary,
    )


def generate_json_report(report: ScanReport) -> str:
    """Render a ScanReport as formatted JSON including remediation examples."""
    payload = report.to_dict()
    for item in payload["findings"]:
        example = REMEDIATION_EXAMPLES.get(item["rule_id"])
        if example:
            item["remediation_example"] = example
    return json.dumps(payload, indent=2)


def generate_markdown_report(report: ScanReport) -> str:
    """Render a ScanReport as a structured Markdown report with remediation snippets."""
    lines: list[str] = [
        "# Cloud Security Posture & IAM Audit Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Generated At (UTC):** `{report.generated_at}`",
        f"- **Files Scanned:** {len(report.scanned_files)}",
        f"- **Posture Score:** **{report.posture_score} / 100** (`{report.posture_rating}`)",
        f"- **Total Findings:** {len(report.findings)}",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for sev in Severity:
        lines.append(f"| {sev.value} | {report.severity_counts.get(sev.value, 0)} |")

    lines.extend(["", "## CIS Benchmark Summary", ""])
    if report.cis_summary:
        lines.extend(["| CIS Benchmark | Findings |", "| --- | ---: |"])
        for cis_id, count in sorted(report.cis_summary.items()):
            lines.append(f"| {cis_id} | {count} |")
    else:
        lines.append("No CIS compliance violations detected.")

    lines.extend(["", "## Detailed Findings", ""])
    if not report.findings:
        lines.append("All audited policies and infrastructure resources passed checks.")
        return "\n".join(lines) + "\n"

    for idx, finding in enumerate(report.findings, start=1):
        lines.extend(
            [
                f"### {idx}. [{finding.severity.value}] {finding.title} (`{finding.rule_id}`)",
                "",
                f"- **CIS Benchmark:** `{finding.cis_benchmark}` — {finding.cis_title}",
                f"- **Resource:** `{finding.resource}`",
                f"- **Source File:** `{finding.source_file}`",
                f"- **Description:** {finding.description}",
                f"- **Remediation:** {finding.remediation}",
            ]
        )
        example = REMEDIATION_EXAMPLES.get(finding.rule_id)
        if example:
            lines.extend(["", "**Remediation Example:**", "", example])
        lines.append("")

    return "\n".join(lines)


def write_reports(
    report: ScanReport,
    output_format: str,
    output_path: str | Path,
) -> list[Path]:
    """Write JSON and/or Markdown reports to disk and return written paths."""
    fmt = output_format.lower()
    target = Path(output_path)
    written: list[Path] = []

    if target.exists() and target.is_dir():
        base = target / "cspm_report"
    elif fmt == "both":
        base = target.with_suffix("") if target.suffix in {".json", ".md"} else target
    else:
        base = target

    if fmt in {"json", "both"}:
        json_path = base.with_suffix(".json") if fmt == "both" or not base.suffix else base
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(generate_json_report(report), encoding="utf-8")
        written.append(json_path)

    if fmt in {"md", "both"}:
        md_path = base.with_suffix(".md") if fmt == "both" or not base.suffix else base
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(generate_markdown_report(report), encoding="utf-8")
        written.append(md_path)

    return written
