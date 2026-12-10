"""Command-line interface and directory scanner for cloud_posture."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

import yaml

from cloud_posture.iam_audit import audit_iam_policy_dict, is_iam_policy_document
from cloud_posture.infra_audit import (
    audit_infra_snapshot_dict,
    audit_terraform_text,
    is_infra_snapshot,
)
from cloud_posture.models import Finding, ScanReport
from cloud_posture.reporter import (
    build_scan_report,
    generate_json_report,
    generate_markdown_report,
    write_reports,
)

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".json", ".yaml", ".yml", ".tf"})


def discover_scan_files(target: Path) -> list[Path]:
    """Discover auditable .json, .yaml, .yml, and .tf files under target."""
    if target.is_file():
        return [target] if target.suffix.lower() in SUPPORTED_EXTENSIONS else []
    if target.is_dir():
        return sorted(
            p
            for p in target.rglob("*")
            if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS
        )
    return []


def scan_file(file_path: Path) -> list[Finding]:
    """Audit a single file, dispatching to IAM and/or infrastructure auditors."""
    suffix = file_path.suffix.lower()
    text = file_path.read_text(encoding="utf-8")

    if suffix == ".tf":
        return audit_terraform_text(text, source_file=str(file_path))

    if suffix == ".json":
        data = json.loads(text)
    elif suffix in {".yaml", ".yml"}:
        data = yaml.safe_load(text)
    else:
        return []

    findings: list[Finding] = []
    if is_iam_policy_document(data):
        findings.extend(
            audit_iam_policy_dict(
                data,
                source_file=str(file_path),
                policy_name=file_path.stem,
            )
        )
    if is_infra_snapshot(data):
        findings.extend(
            audit_infra_snapshot_dict(data, source_file=str(file_path))
        )
    return findings


def scan_path(target: str | Path) -> ScanReport:
    """Scan a file or directory and return a complete ScanReport."""
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target_path}")

    files = discover_scan_files(target_path)
    all_findings: list[Finding] = []
    for file_path in files:
        all_findings.extend(scan_file(file_path))

    return build_scan_report(
        target=str(target_path),
        scanned_files=[str(p) for p in files],
        findings=all_findings,
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the cloud_posture CLI."""
    parser = argparse.ArgumentParser(
        prog="cloud-posture",
        description="Cloud Security Posture Management (CSPM) & IAM Policy Auditor",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan IAM policy JSONs, cloud snapshots, and Terraform (.tf) files",
    )
    scan_parser.add_argument(
        "path",
        help="File or directory path to audit",
    )
    scan_parser.add_argument(
        "--format",
        choices=("json", "md", "both"),
        default="md",
        help="Report output format (default: md)",
    )
    scan_parser.add_argument(
        "--output",
        default=None,
        help="Output file path (or directory when writing reports to disk)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        try:
            report = scan_path(args.path)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        except (json.JSONDecodeError, yaml.YAMLError) as exc:
            print(f"Parse error: {exc}", file=sys.stderr)
            return 2

        if args.output:
            written = write_reports(report, args.format, args.output)
            for path in written:
                print(f"Wrote {path}")
            print(
                f"Posture Score: {report.posture_score}/100 "
                f"({report.posture_rating}) | Findings: {len(report.findings)}"
            )
            return 0

        if args.format == "json":
            print(generate_json_report(report))
        elif args.format == "md":
            print(generate_markdown_report(report))
        else:
            print(generate_markdown_report(report))
            print(generate_json_report(report))
        return 0

    return 1
