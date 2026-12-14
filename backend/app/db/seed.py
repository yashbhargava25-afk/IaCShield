"""Idempotent database initialization and realistic CSPM seed data."""

from __future__ import annotations

import asyncio

from sqlalchemy import select

from app.config import get_settings
from app.cspm.auditor import calculate_compliance_posture
from app.db.models import Base, CloudAuditScan, MisconfigurationFinding
from app.db.session import AsyncSessionLocal, engine

SEED_SCANS: list[dict] = [
    {
        "scan_code": "CSPM-2026-1001",
        "environment_name": "prod-aws-storage-net",
        "artifact_type": "TERRAFORM_HCL",
        "scan_duration_ms": 42.8,
        "findings": [
            {
                "rule_id": "CIS-AWS-2.1.5",
                "framework": "CIS_AWS_V3",
                "severity": "CRITICAL",
                "resource_identifier": "aws_s3_bucket.customer_datalake",
                "title": "S3 bucket exposes public ACL (public-read)",
                "blast_radius": "PUBLIC_INTERNET",
                "evidence_snippet": 'aws_s3_bucket.customer_datalake: acl = "public-read"',
                "remediation_patch": (
                    'resource "aws_s3_bucket_public_access_block" "customer_datalake_pab" {\n'
                    "  bucket                  = aws_s3_bucket.customer_datalake.id\n"
                    "  block_public_acls       = true\n"
                    "  block_public_policy     = true\n"
                    "  ignore_public_acls      = true\n"
                    "  restrict_public_buckets = true\n"
                    "}"
                ),
                "status": "OPEN",
            },
            {
                "rule_id": "CIS-AWS-5.2",
                "framework": "CIS_AWS_V3",
                "severity": "HIGH",
                "resource_identifier": "aws_security_group.bastion_ingress",
                "title": "Security group permits 0.0.0.0/0 ingress on 22/SSH",
                "blast_radius": "PUBLIC_INTERNET",
                "evidence_snippet": 'aws_security_group.bastion_ingress: from_port=22, to_port=22, cidr_blocks=["0.0.0.0/0"]',
                "remediation_patch": (
                    'resource "aws_security_group" "bastion_ingress" {\n'
                    "  ingress {\n"
                    "    from_port   = 22\n"
                    "    to_port     = 22\n"
                    '    protocol    = "tcp"\n'
                    '    cidr_blocks = ["10.20.0.0/16"]\n'
                    "  }\n"
                    "}"
                ),
                "status": "OPEN",
            },
            {
                "rule_id": "CIS-AWS-2.3.1",
                "framework": "CIS_AWS_V3",
                "severity": "HIGH",
                "resource_identifier": "aws_db_instance.orders_postgres",
                "title": "aws_db_instance does not enforce storage encryption at rest",
                "blast_radius": "UNENCRYPTED_DATA_AT_REST",
                "evidence_snippet": "aws_db_instance.orders_postgres: storage_encrypted = false",
                "remediation_patch": (
                    'resource "aws_db_instance" "orders_postgres" {\n'
                    "  storage_encrypted = true\n"
                    "  kms_key_id        = aws_kms_key.cloudguard_cmk.arn\n"
                    "}"
                ),
                "status": "OPEN",
            },
        ],
    },
    {
        "scan_code": "CSPM-2026-1002",
        "environment_name": "eks-payments-cluster",
        "artifact_type": "KUBERNETES_YAML",
        "scan_duration_ms": 31.4,
        "findings": [
            {
                "rule_id": "CIS-K8S-5.2.1",
                "framework": "CIS_K8S_V1.8",
                "severity": "CRITICAL",
                "resource_identifier": "Deployment/payments/payments-debug-agent[debug-sidecar]",
                "title": "Container 'debug-sidecar' runs in privileged mode (privileged: true)",
                "blast_radius": "CLUSTER_ADMIN_ESCALATION",
                "evidence_snippet": "Deployment/payments/payments-debug-agent container 'debug-sidecar': securityContext.privileged: true",
                "remediation_patch": (
                    "name: debug-sidecar\n"
                    "securityContext:\n"
                    "  privileged: false\n"
                    "  allowPrivilegeEscalation: false\n"
                    "  readOnlyRootFilesystem: true\n"
                    "  runAsNonRoot: true\n"
                    "  runAsUser: 10001\n"
                    "  capabilities:\n"
                    "    drop:\n"
                    "      - ALL"
                ),
                "status": "OPEN",
            },
            {
                "rule_id": "CIS-K8S-5.1.3",
                "framework": "CIS_K8S_V1.8",
                "severity": "CRITICAL",
                "resource_identifier": "ClusterRole/payments-wildcard-admin",
                "title": "ClusterRole 'payments-wildcard-admin' grants wildcard RBAC permissions",
                "blast_radius": "CLUSTER_ADMIN_ESCALATION",
                "evidence_snippet": "ClusterRole/payments-wildcard-admin rules[0]: apiGroups=['*'], resources=['*'], verbs=['*']",
                "remediation_patch": (
                    "apiVersion: rbac.authorization.k8s.io/v1\n"
                    "kind: ClusterRole\n"
                    "metadata:\n"
                    "  name: payments-wildcard-admin\n"
                    "rules:\n"
                    "  - apiGroups: ['', 'apps']\n"
                    "    resources: ['pods', 'deployments']\n"
                    "    verbs: ['get', 'list', 'watch']"
                ),
                "status": "OPEN",
            },
            {
                "rule_id": "CIS-K8S-5.2.4",
                "framework": "CIS_K8S_V1.8",
                "severity": "HIGH",
                "resource_identifier": "Deployment/payments/payments-debug-agent",
                "title": "Pod shares hostNetwork namespace",
                "blast_radius": "PUBLIC_INTERNET",
                "evidence_snippet": "Deployment/payments/payments-debug-agent: spec.hostNetwork: true",
                "remediation_patch": (
                    "spec:\n"
                    "  hostNetwork: false\n"
                    "  hostPID: false\n"
                    "  hostIPC: false"
                ),
                "status": "OPEN",
            },
        ],
    },
    {
        "scan_code": "CSPM-2026-1003",
        "environment_name": "ci-deployer-iam-role",
        "artifact_type": "AWS_IAM_POLICY",
        "scan_duration_ms": 18.6,
        "findings": [
            {
                "rule_id": "IAM-PRIV-ESC-002",
                "framework": "NIST_800_53",
                "severity": "CRITICAL",
                "resource_identifier": "iam:policy/PassRoleEscalationGraph",
                "title": "Privilege-escalation chain detected: iam:PassRole combined with lambda:createfunction",
                "blast_radius": "ACCOUNT_WIDE_WILDCARD",
                "evidence_snippet": "PassRole in ['DeployerPassRole'] + execution actions ['lambda:createfunction']",
                "remediation_patch": (
                    '{\n'
                    '  "Version": "2012-10-17",\n'
                    '  "Statement": [\n'
                    '    {\n'
                    '      "Sid": "ScopedPassRoleForApprovedService",\n'
                    '      "Effect": "Allow",\n'
                    '      "Action": "iam:PassRole",\n'
                    '      "Resource": "arn:aws:iam::123456789012:role/scoped-lambda-exec-role",\n'
                    '      "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}\n'
                    '    }\n'
                    '  ]\n'
                    '}'
                ),
                "status": "OPEN",
            },
            {
                "rule_id": "CIS-AWS-1.10",
                "framework": "CIS_AWS_V3",
                "severity": "MEDIUM",
                "resource_identifier": "iam:policy/DeployerPassRole",
                "title": "Privileged IAM statement 'DeployerPassRole' lacks MFA enforcement condition",
                "blast_radius": "ROOT_ACCOUNT_COMPROMISE",
                "evidence_snippet": "DeployerPassRole: missing Condition Bool aws:MultiFactorAuthPresent=true",
                "remediation_patch": (
                    '{\n'
                    '  "Sid": "DeployerPassRole",\n'
                    '  "Effect": "Allow",\n'
                    '  "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}\n'
                    '}'
                ),
                "status": "OPEN",
            },
        ],
    },
    {
        "scan_code": "CSPM-2026-1004",
        "environment_name": "prod-kms-hardened-vpc",
        "artifact_type": "TERRAFORM_HCL",
        "scan_duration_ms": 22.1,
        "findings": [
            {
                "rule_id": "CIS-AWS-5.6",
                "framework": "AWS_WELL_ARCHITECTED",
                "severity": "MEDIUM",
                "resource_identifier": "aws_instance.hardened_worker",
                "title": "EC2 metadata service permits IMDSv1 (http_tokens = optional)",
                "blast_radius": "PUBLIC_INTERNET",
                "evidence_snippet": 'aws_instance.hardened_worker: metadata_options.http_tokens = "optional"',
                "remediation_patch": (
                    'resource "aws_instance" "hardened_worker" {\n'
                    "  metadata_options {\n"
                    '    http_endpoint = "enabled"\n'
                    '    http_tokens   = "required"\n'
                    "  }\n"
                    "}"
                ),
                "status": "REMEDIATED",
            }
        ],
    },
]


async def init_and_seed() -> None:
    """Idempotently create database tables and seed baseline CSPM audit scans."""
    settings = get_settings()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        existing_codes_result = await session.execute(
            select(CloudAuditScan.scan_code)
        )
        existing_codes = set(existing_codes_result.scalars().all())

        for scan_def in SEED_SCANS:
            if scan_def["scan_code"] in existing_codes:
                continue

            finding_models = [
                MisconfigurationFinding(
                    rule_id=f["rule_id"],
                    framework=f["framework"],
                    severity=f["severity"],
                    resource_identifier=f["resource_identifier"],
                    title=f["title"],
                    blast_radius=f["blast_radius"],
                    evidence_snippet=f["evidence_snippet"],
                    remediation_patch=f["remediation_patch"],
                    status=f.get("status", "OPEN"),
                )
                for f in scan_def["findings"]
            ]

            score, cis_status, crit, high, med = calculate_compliance_posture(
                finding_models,
                pass_threshold=settings.compliance_pass_threshold,
            )

            scan = CloudAuditScan(
                scan_code=scan_def["scan_code"],
                environment_name=scan_def["environment_name"],
                artifact_type=scan_def["artifact_type"],
                compliance_score=score,
                cis_status=cis_status,
                critical_count=crit,
                high_count=high,
                medium_count=med,
                scan_duration_ms=scan_def["scan_duration_ms"],
                findings=finding_models,
            )
            session.add(scan)

        await session.commit()


if __name__ == "__main__":
    asyncio.run(init_and_seed())
