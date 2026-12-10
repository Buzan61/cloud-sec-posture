"""Shared data models and helper utilities for cloud_posture."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity levels ordered from highest to lowest risk."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        """Return numeric sort rank (lower value means higher severity)."""
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        return order[self]


@dataclass(slots=True)
class Finding:
    """Represents a single security posture or IAM policy audit finding."""

    rule_id: str
    title: str
    severity: Severity
    resource: str
    source_file: str
    description: str
    remediation: str
    cis_benchmark: str = ""
    cis_title: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding into a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "resource": self.resource,
            "source_file": self.source_file,
            "description": self.description,
            "remediation": self.remediation,
            "cis_benchmark": self.cis_benchmark,
            "cis_title": self.cis_title,
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class ScanReport:
    """Aggregated CSPM and IAM audit report."""

    target: str
    scanned_files: list[str]
    findings: list[Finding]
    posture_score: int
    posture_rating: str
    severity_counts: dict[str, int]
    cis_summary: dict[str, int]
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete scan report into a dictionary."""
        return {
            "target": self.target,
            "generated_at": self.generated_at,
            "posture_score": self.posture_score,
            "posture_rating": self.posture_rating,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "cis_summary": self.cis_summary,
            "scanned_files": self.scanned_files,
            "findings": [f.to_dict() for f in self.findings],
        }


def ensure_list(value: Any) -> list[Any]:
    """Normalize None, scalar values, or iterables into a list."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return [value]
