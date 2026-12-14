"""CloudGuard Policy Accuracy & Latency Benchmark CLI.

Evaluates 32 labeled Terraform HCL, Kubernetes YAML, AWS IAM JSON, and RFC-5322 .eml
fixtures against the CloudGuard CSPM control plane (HTTP API or local engine mode)
and emits Precision, Recall, F1 Score, False Positive Rate, Patch Coverage, and Latency.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import numpy as np
from rich.console import Console
from rich.table import Table


@dataclass(frozen=True)
class BenchmarkFixture:
    """A labeled IaC, IAM, or cloud alert fixture for accuracy & latency evaluation."""

    fixture_id: str
    artifact_type: str
    environment_name: str
    expected_vulnerable: bool
    expected_rule_ids: tuple[str, ...]
    content: str


FIXTURES: list[BenchmarkFixture] = [
    # --- Terraform HCL (10 fixtures: 7 vulnerable, 3 compliant) ---
    BenchmarkFixture(
        "TF-01",
        "TERRAFORM_HCL",
        "bench-tf-s3-public-acl",
        True,
        ("CIS-AWS-2.1.5",),
        'resource "aws_s3_bucket" "public_logs" {\n  bucket = "bench-public-logs"\n  acl = "public-read"\n}',
    ),
    BenchmarkFixture(
        "TF-02",
        "TERRAFORM_HCL",
        "bench-tf-s3-pab-disabled",
        True,
        ("CIS-AWS-2.1.5",),
        'resource "aws_s3_bucket_public_access_block" "pab" {\n  bucket = aws_s3_bucket.x.id\n  block_public_acls = false\n  block_public_policy = true\n}',
    ),
    BenchmarkFixture(
        "TF-03",
        "TERRAFORM_HCL",
        "bench-tf-s3-no-sse",
        True,
        ("CIS-AWS-2.1.1",),
        'resource "aws_s3_bucket" "raw_events" {\n  bucket = "bench-raw-events"\n  acl = "private"\n}',
    ),
    BenchmarkFixture(
        "TF-04",
        "TERRAFORM_HCL",
        "bench-tf-rds-unencrypted",
        True,
        ("CIS-AWS-2.3.1",),
        'resource "aws_db_instance" "analytics" {\n  identifier = "bench-db"\n  storage_encrypted = false\n}',
    ),
    BenchmarkFixture(
        "TF-05",
        "TERRAFORM_HCL",
        "bench-tf-sg-ssh-world",
        True,
        ("CIS-AWS-5.2",),
        'resource "aws_security_group" "ssh_world" {\n  name = "ssh-world"\n  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}',
    ),
    BenchmarkFixture(
        "TF-06",
        "TERRAFORM_HCL",
        "bench-tf-sg-rdp-world",
        True,
        ("CIS-AWS-5.2",),
        'resource "aws_security_group" "rdp_world" {\n  name = "rdp-world"\n  ingress {\n    from_port = 3389\n    to_port = 3389\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}',
    ),
    BenchmarkFixture(
        "TF-07",
        "TERRAFORM_HCL",
        "bench-tf-ec2-imdsv1",
        True,
        ("CIS-AWS-5.6",),
        'resource "aws_instance" "legacy_web" {\n  ami = "ami-0abc123"\n  metadata_options {\n    http_tokens = "optional"\n  }\n}',
    ),
    BenchmarkFixture(
        "TF-08",
        "TERRAFORM_HCL",
        "bench-tf-hardened-s3",
        False,
        (),
        (
            'resource "aws_s3_bucket" "vault" {\n  bucket = "bench-vault"\n  acl = "private"\n}\n'
            'resource "aws_s3_bucket_public_access_block" "vault_pab" {\n  bucket = aws_s3_bucket.vault.id\n'
            '  block_public_acls = true\n  block_public_policy = true\n  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n'
            'resource "aws_s3_bucket_server_side_encryption_configuration" "vault_sse" {\n  bucket = aws_s3_bucket.vault.id\n}'
        ),
    ),
    BenchmarkFixture(
        "TF-09",
        "TERRAFORM_HCL",
        "bench-tf-hardened-rds-sg",
        False,
        (),
        (
            'resource "aws_db_instance" "ledger" {\n  identifier = "ledger"\n  storage_encrypted = true\n}\n'
            'resource "aws_security_group" "internal_tls" {\n  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n}'
        ),
    ),
    BenchmarkFixture(
        "TF-10",
        "TERRAFORM_HCL",
        "bench-tf-hardened-imdsv2",
        False,
        (),
        'resource "aws_instance" "hardened_ec2" {\n  ami = "ami-0abc123"\n  metadata_options {\n    http_endpoint = "enabled"\n    http_tokens = "required"\n  }\n}',
    ),
    # --- Kubernetes YAML (8 fixtures: 5 vulnerable, 3 compliant) ---
    BenchmarkFixture(
        "K8S-01",
        "KUBERNETES_YAML",
        "bench-k8s-privileged-pod",
        True,
        ("CIS-K8S-5.2.1",),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: priv-pod\nspec:\n  containers:\n    - name: app\n      securityContext:\n        privileged: true\n",
    ),
    BenchmarkFixture(
        "K8S-02",
        "KUBERNETES_YAML",
        "bench-k8s-root-uid",
        True,
        ("CIS-K8S-5.2.6",),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: root-api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          securityContext:\n            runAsUser: 0\n",
    ),
    BenchmarkFixture(
        "K8S-03",
        "KUBERNETES_YAML",
        "bench-k8s-hostnetwork",
        True,
        ("CIS-K8S-5.2.4",),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: hostnet-pod\nspec:\n  hostNetwork: true\n  containers:\n    - name: net\n      image: nginx:1.27\n",
    ),
    BenchmarkFixture(
        "K8S-04",
        "KUBERNETES_YAML",
        "bench-k8s-clusterrole-wildcard",
        True,
        ("CIS-K8S-5.1.3",),
        'apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: super-admin\nrules:\n  - apiGroups: ["*"]\n    resources: ["*"]\n    verbs: ["*"]\n',
    ),
    BenchmarkFixture(
        "K8S-05",
        "KUBERNETES_YAML",
        "bench-k8s-role-wildcard-verbs",
        True,
        ("CIS-K8S-5.1.3",),
        'apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: ns-wildcard\n  namespace: prod\nrules:\n  - apiGroups: [""]\n    resources: ["secrets"]\n    verbs: ["*"]\n',
    ),
    BenchmarkFixture(
        "K8S-06",
        "KUBERNETES_YAML",
        "bench-k8s-hardened-deploy",
        False,
        (),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: hardened-api\nspec:\n  template:\n    spec:\n      hostNetwork: false\n      containers:\n        - name: api\n          securityContext:\n            privileged: false\n            runAsNonRoot: true\n            runAsUser: 10001\n",
    ),
    BenchmarkFixture(
        "K8S-07",
        "KUBERNETES_YAML",
        "bench-k8s-scoped-clusterrole",
        False,
        (),
        'apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: readonly-pods\nrules:\n  - apiGroups: [""]\n    resources: ["pods"]\n    verbs: ["get", "list", "watch"]\n',
    ),
    BenchmarkFixture(
        "K8S-08",
        "KUBERNETES_YAML",
        "bench-k8s-hardened-cronjob",
        False,
        (),
        "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nightly-audit\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          hostNetwork: false\n          containers:\n            - name: job\n              securityContext:\n                privileged: false\n                runAsUser: 2000\n",
    ),
    # --- AWS IAM JSON (8 fixtures: 5 vulnerable, 3 compliant) ---
    BenchmarkFixture(
        "IAM-01",
        "AWS_IAM_POLICY",
        "bench-iam-wildcard-admin",
        True,
        ("IAM-PRIV-ESC-001", "CIS-AWS-1.10"),
        json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "AdminAll", "Effect": "Allow", "Action": "*", "Resource": "*"}]}),
    ),
    BenchmarkFixture(
        "IAM-02",
        "AWS_IAM_POLICY",
        "bench-iam-passrole-lambda",
        True,
        ("IAM-PRIV-ESC-002",),
        json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "PassRoleLambda", "Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction"], "Resource": "*"}]}),
    ),
    BenchmarkFixture(
        "IAM-03",
        "AWS_IAM_POLICY",
        "bench-iam-passrole-ec2",
        True,
        ("IAM-PRIV-ESC-002",),
        json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "PassRoleEC2", "Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}]}),
    ),
    BenchmarkFixture(
        "IAM-04",
        "AWS_IAM_POLICY",
        "bench-iam-attach-role-policy",
        True,
        ("IAM-PRIV-ESC-002",),
        json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "AttachRole", "Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": "*"}]}),
    ),
    BenchmarkFixture(
        "IAM-05",
        "AWS_IAM_POLICY",
        "bench-iam-missing-mfa",
        True,
        ("CIS-AWS-1.10",),
        json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "KmsNoMfa", "Effect": "Allow", "Action": "kms:*", "Resource": "arn:aws:kms:us-east-1:123456789012:key/*"}]}),
    ),
    BenchmarkFixture(
        "IAM-06",
        "AWS_IAM_POLICY",
        "bench-iam-scoped-s3-read-mfa",
        False,
        (),
        json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "ReadLogs", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::corp-logs/*", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]}),
    ),
    BenchmarkFixture(
        "IAM-07",
        "AWS_IAM_POLICY",
        "bench-iam-explicit-deny",
        False,
        (),
        json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "DenyRoot", "Effect": "Deny", "Action": "*", "Resource": "*"}]}),
    ),
    BenchmarkFixture(
        "IAM-08",
        "AWS_IAM_POLICY",
        "bench-iam-scoped-ec2-mfa",
        False,
        (),
        json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "DescribeOnly", "Effect": "Allow", "Action": ["ec2:DescribeInstances"], "Resource": "*", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]}),
    ),
    # --- Cloud Security Alert .eml (6 fixtures: 4 alert threats, 2 benign) ---
    BenchmarkFixture(
        "EML-01",
        "CLOUD_ALERT_EML",
        "bench-eml-guardduty-root",
        True,
        ("GUARDDUTY-ROOT-LOGIN",),
        "From: guardduty@amazonaws.com\nTo: secops@cloudguard.io\nSubject: GuardDuty Root ConsoleLogin without MFA\n\nAccount: 111122223333\nPrincipal: arn:aws:iam::111122223333:root\nSourceIP: 198.51.100.10\n",
    ),
    BenchmarkFixture(
        "EML-02",
        "CLOUD_ALERT_EML",
        "bench-eml-cloudtrail-stoplogging",
        True,
        ("CIS-AWS-3.1-TAMPER",),
        "From: alerts@amazonaws.com\nTo: secops@cloudguard.io\nSubject: CloudTrail StopLogging Detected\n\nAccount: 222233334444\nTrail Name: org-sec-trail\nActor: arn:aws:iam::222233334444:user/compromised\nSourceIP: 203.0.113.55\n",
    ),
    BenchmarkFixture(
        "EML-03",
        "CLOUD_ALERT_EML",
        "bench-eml-cloudtrail-deletetrail",
        True,
        ("CIS-AWS-3.1-TAMPER",),
        "From: alerts@amazonaws.com\nTo: secops@cloudguard.io\nSubject: CloudTrail DeleteTrail Event\n\nAccount: 333344445555\nTrail Name: prod-audit\nSourceIP: 203.0.113.77\n",
    ),
    BenchmarkFixture(
        "EML-04",
        "CLOUD_ALERT_EML",
        "bench-eml-s3-public-policy",
        True,
        ("GUARDDUTY-S3-PUBLIC-EXPOSURE",),
        "From: securityhub@amazonaws.com\nTo: secops@cloudguard.io\nSubject: S3 PutBucketPolicy Public Exposure\n\nAccount: 444455556666\nBucket Name: customer-exports-prod\nDetails: Granted AllUsers public-read access.\n",
    ),
    BenchmarkFixture(
        "EML-05",
        "CLOUD_ALERT_EML",
        "bench-eml-benign-billing",
        False,
        (),
        "From: billing@amazonaws.com\nTo: finops@cloudguard.io\nSubject: Monthly AWS Invoice Ready\n\nYour monthly AWS statement for account 555566667777 is available in the Billing console.\n",
    ),
    BenchmarkFixture(
        "EML-06",
        "CLOUD_ALERT_EML",
        "bench-eml-benign-maintenance",
        False,
        (),
        "From: health@amazonaws.com\nTo: ops@cloudguard.io\nSubject: Scheduled RDS Maintenance Window Notice\n\nRoutine minor engine patch scheduled for Sunday 03:00 UTC.\n",
    ),
]


def _evaluate_via_http(
    client: httpx.Client,
    base_url: str,
    fixture: BenchmarkFixture,
) -> tuple[list[dict[str, Any]], float]:
    t0 = time.perf_counter()
    if fixture.artifact_type == "CLOUD_ALERT_EML":
        resp = client.post(
            f"{base_url}/api/v1/scans/audit-eml",
            files={"file": (f"{fixture.fixture_id}.eml", fixture.content.encode("utf-8"), "message/rfc822")},
            data={"environment_name": fixture.environment_name},
        )
    else:
        resp = client.post(
            f"{base_url}/api/v1/scans/audit",
            json={
                "environment_name": fixture.environment_name,
                "artifact_type": fixture.artifact_type,
                "content": fixture.content,
            },
        )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    resp.raise_for_status()
    data = resp.json()
    return data.get("findings", []), elapsed_ms


def _evaluate_local(fixture: BenchmarkFixture) -> tuple[list[dict[str, Any]], float]:
    backend_dir = Path(__file__).resolve().parent.parent / "backend"
    if str(backend_dir) not in sys.path:
        sys.path.insert(0, str(backend_dir))
    from app.cspm.auditor import audit_artifact

    t0 = time.perf_counter()
    res = audit_artifact(fixture.artifact_type, fixture.content)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    findings = [
        {"rule_id": f.rule_id, "remediation_patch": f.remediation_patch}
        for f in res.findings
    ]
    return findings, elapsed_ms


def run_benchmark(
    base_url: str,
    output_path: Path,
    local_only: bool = False,
) -> dict[str, Any]:
    """Execute all labeled fixtures and compute precision/recall/F1/FPR/latency."""
    console = Console()
    mode = "local-engine" if local_only else "http-api"

    results: list[dict[str, Any]] = []
    client: httpx.Client | None = None
    if not local_only:
        client = httpx.Client(timeout=15.0)
        try:
            health = client.get(f"{base_url.rstrip('/')}/health")
            health.raise_for_status()
        except (httpx.HTTPError, OSError) as exc:
            console.print(
                f"[yellow]API at {base_url} unavailable ({exc}); falling back to local CSPM engine.[/yellow]"
            )
            client.close()
            client = None
            mode = "local-engine"

    try:
        for fixture in FIXTURES:
            if client is not None:
                findings, latency_ms = _evaluate_via_http(
                    client, base_url.rstrip("/"), fixture
                )
            else:
                findings, latency_ms = _evaluate_local(fixture)

            detected_rules = {f["rule_id"] for f in findings}
            predicted_vulnerable = len(findings) > 0
            expected_rules_hit = set(fixture.expected_rule_ids).issubset(detected_rules)
            patch_hits = sum(
                1 for f in findings if str(f.get("remediation_patch", "")).strip()
            )

            results.append(
                {
                    "fixture_id": fixture.fixture_id,
                    "artifact_type": fixture.artifact_type,
                    "expected_vulnerable": fixture.expected_vulnerable,
                    "predicted_vulnerable": predicted_vulnerable,
                    "expected_rules_hit": expected_rules_hit,
                    "finding_count": len(findings),
                    "patch_hits": patch_hits,
                    "latency_ms": latency_ms,
                }
            )
    finally:
        if client is not None:
            client.close()

    def _summarize(subset: list[dict[str, Any]]) -> dict[str, float | int]:
        tp = sum(
            1
            for r in subset
            if r["expected_vulnerable"] and r["predicted_vulnerable"] and r["expected_rules_hit"]
        )
        fn = sum(
            1
            for r in subset
            if r["expected_vulnerable"] and not (r["predicted_vulnerable"] and r["expected_rules_hit"])
        )
        fp = sum(
            1
            for r in subset
            if not r["expected_vulnerable"] and r["predicted_vulnerable"]
        )
        tn = sum(
            1
            for r in subset
            if not r["expected_vulnerable"] and not r["predicted_vulnerable"]
        )
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (
            (2 * precision * recall) / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

        total_findings = sum(r["finding_count"] for r in subset)
        total_patches = sum(r["patch_hits"] for r in subset)
        patch_cov = (
            (total_patches / total_findings) * 100.0 if total_findings > 0 else 100.0
        )
        latencies = np.array([r["latency_ms"] for r in subset], dtype=float)
        return {
            "count": len(subset),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": round(precision * 100.0, 2),
            "recall": round(recall * 100.0, 2),
            "f1": round(f1 * 100.0, 2),
            "fpr": round(fpr * 100.0, 2),
            "patch_coverage": round(patch_cov, 2),
            "mean_ms": round(float(np.mean(latencies)), 2),
            "p95_ms": round(float(np.percentile(latencies, 95)), 2),
        }

    overall = _summarize(results)
    engines = ["TERRAFORM_HCL", "KUBERNETES_YAML", "AWS_IAM_POLICY", "CLOUD_ALERT_EML"]
    per_engine = {
        eng: _summarize([r for r in results if r["artifact_type"] == eng])
        for eng in engines
    }

    table = Table(title=f"CloudGuard CSPM Policy Benchmark ({len(FIXTURES)} Fixtures · {mode})")
    table.add_column("Engine", style="cyan", no_wrap=True)
    table.add_column("Fixtures", justify="right")
    table.add_column("Precision", justify="right", style="green")
    table.add_column("Recall", justify="right", style="green")
    table.add_column("F1 Score", justify="right", style="bold green")
    table.add_column("FPR", justify="right", style="yellow")
    table.add_column("Patch Cov", justify="right")
    table.add_column("Mean (ms)", justify="right")
    table.add_column("p95 (ms)", justify="right")

    for eng in engines:
        m = per_engine[eng]
        table.add_row(
            eng,
            str(m["count"]),
            f"{m['precision']:.2f}%",
            f"{m['recall']:.2f}%",
            f"{m['f1']:.2f}%",
            f"{m['fpr']:.2f}%",
            f"{m['patch_coverage']:.1f}%",
            f"{m['mean_ms']:.2f}",
            f"{m['p95_ms']:.2f}",
        )

    table.add_section()
    table.add_row(
        "OVERALL",
        str(overall["count"]),
        f"{overall['precision']:.2f}%",
        f"{overall['recall']:.2f}%",
        f"{overall['f1']:.2f}%",
        f"{overall['fpr']:.2f}%",
        f"{overall['patch_coverage']:.1f}%",
        f"{overall['mean_ms']:.2f}",
        f"{overall['p95_ms']:.2f}",
    )
    console.print(table)

    # Write Markdown report
    output_path.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# CloudGuard Policy Accuracy & Latency Benchmark",
        "",
        f"- **Evaluated:** {timestamp}",
        f"- **Execution Mode:** `{mode}` (`{base_url}`)",
        f"- **Dataset Size:** {len(FIXTURES)} labeled fixtures (Terraform HCL, Kubernetes YAML, AWS IAM JSON, RFC-5322 `.eml`)",
        "",
        "## Summary Metrics",
        "",
        "| Engine | Fixtures | Precision | Recall | F1 Score | FPR | Patch Coverage | Mean Latency (ms) | p95 Latency (ms) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for eng in engines:
        m = per_engine[eng]
        lines.append(
            f"| `{eng}` | {m['count']} | {m['precision']:.2f}% | {m['recall']:.2f}% | "
            f"{m['f1']:.2f}% | {m['fpr']:.2f}% | {m['patch_coverage']:.1f}% | "
            f"{m['mean_ms']:.2f} | {m['p95_ms']:.2f} |"
        )
    lines.append(
        f"| **OVERALL** | **{overall['count']}** | **{overall['precision']:.2f}%** | "
        f"**{overall['recall']:.2f}%** | **{overall['f1']:.2f}%** | **{overall['fpr']:.2f}%** | "
        f"**{overall['patch_coverage']:.1f}%** | **{overall['mean_ms']:.2f}** | **{overall['p95_ms']:.2f}** |"
    )
    lines.append("")
    output_path.write_text("\n".join(lines), encoding="utf-8")
    console.print(f"[green]Benchmark report written to {output_path}[/green]")
    return {"overall": overall, "per_engine": per_engine, "mode": mode}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CloudGuard Policy Accuracy & Latency Benchmark CLI"
    )
    parser.add_argument(
        "--url",
        default="http://localhost:8000",
        help="CloudGuard FastAPI base URL (default: http://localhost:8000)",
    )
    parser.add_argument(
        "--output",
        default="benchmarks/latest_results.md",
        help="Markdown report output path",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="Evaluate directly against local backend.app.cspm.auditor without HTTP",
    )
    args = parser.parse_args()
    run_benchmark(
        base_url=args.url,
        output_path=Path(args.output),
        local_only=args.local,
    )


if __name__ == "__main__":
    main()
