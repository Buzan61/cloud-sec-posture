# cloud-sec-posture

A defensive Cloud Security Posture Management (CSPM) & IAM Policy Auditor written in Python 3.11+.

## Features

- **IAM Policy Auditing (`cloud_posture/iam_audit.py`)**
  - Detects full administrative wildcards (`Action: "*"` + `Resource: "*"`) (`IAM-001`)
  - Identifies privilege escalation vectors (`iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachUserPolicy`, `sts:AssumeRole` on `*`, etc.) (`IAM-002`)
  - Flags missing MFA enforcement conditions on sensitive actions (`IAM-003`)
  - Flags unrestricted `Principal: "*"` trust/resource policies lacking `Condition` constraints (`IAM-004`)
- **Infrastructure & Terraform Auditing (`cloud_posture/infra_audit.py`)**
  - Audits JSON/YAML cloud snapshots and Terraform (`.tf`) configurations
  - Detects public S3 buckets/ACLs and missing `PublicAccessBlock` controls (`INFRA-001`)
  - Detects unencrypted EBS volumes, S3 buckets, and RDS instances (`INFRA-002`)
  - Flags Security Groups permitting `0.0.0.0/0` or `::/0` ingress on sensitive ports (`22`, `3389`, `3306`, `5432`, `27017`, `6379`) or all ports (`-1`) (`INFRA-003`)
  - Flags missing/disabled CloudTrail and VPC Flow Logs (`INFRA-004`) and disabled RDS backups (`INFRA-005`)
- **CIS Benchmark Mapping & Reporting (`cloud_posture/reporter.py`)**
  - Maps all findings to CIS Cloud Benchmark IDs
  - Computes a weighted 0–100 security posture score and rating tier
  - Generates JSON and Markdown reports with remediation examples

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Scan synthetic sample directory and print Markdown report
python -m cloud_posture scan samples/

# Write both JSON and Markdown reports to disk
python -m cloud_posture scan samples/ --format both --output reports/audit

# Scan a single Terraform file as JSON
python -m cloud_posture scan samples/main.tf --format json
```

## Testing

```bash
python -m pytest -v
```
