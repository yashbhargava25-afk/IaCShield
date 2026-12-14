export type ArtifactType =
  | "TERRAFORM_HCL"
  | "KUBERNETES_YAML"
  | "AWS_IAM_POLICY"
  | "CLOUD_ALERT_EML";

export type CisStatus = "COMPLIANT" | "DRIFT_DETECTED" | "NON_COMPLIANT";

export type FindingStatus = "OPEN" | "REMEDIATED" | "SUPPRESSED";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type PresetName =
  | "aws_public_s3_sg"
  | "k8s_privileged_clusterrole"
  | "iam_wildcard_privesc"
  | "guardduty_root_alert_eml"
  | "hardened_terraform_vpc";

export interface FindingOut {
  id: string;
  scan_id: string;
  rule_id: string;
  framework: string;
  severity: Severity | string;
  resource_identifier: string;
  title: string;
  blast_radius: string;
  evidence_snippet: string;
  remediation_patch: string;
  status: FindingStatus;
  created_at: string;
}

export interface ScanOut {
  id: string;
  scan_code: string;
  environment_name: string;
  artifact_type: ArtifactType;
  compliance_score: number;
  cis_status: CisStatus;
  critical_count: number;
  high_count: number;
  medium_count: number;
  scan_duration_ms: number;
  created_at: string;
  findings: FindingOut[];
  alert_metadata?: Record<string, string> | null;
}

export interface FindingPatchOut {
  finding: FindingOut;
  scan_id: string;
  scan_code: string;
  compliance_score: number;
  cis_status: CisStatus;
  critical_count: number;
  high_count: number;
  medium_count: number;
}

export interface HealthOut {
  status: string;
  service: string;
  database: string;
  redis: string;
  compliance_pass_threshold: number;
}

export interface PresetDefinition {
  preset: PresetName;
  label: string;
  artifact_type: ArtifactType;
  environment_name: string;
  sample_content: string;
  badge: string;
}

export const PRESET_DEFINITIONS: PresetDefinition[] = [
  {
    preset: "aws_public_s3_sg",
    label: "AWS Public S3 + Open SSH SG",
    artifact_type: "TERRAFORM_HCL",
    environment_name: "prod-aws-storage-net",
    badge: "Terraform HCL",
    sample_content: `resource "aws_s3_bucket" "customer_datalake" {
  bucket = "cloudguard-prod-customer-datalake"
  acl    = "public-read"
}

resource "aws_security_group" "bastion_ingress" {
  name = "prod-bastion-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "orders_postgres" {
  identifier        = "prod-orders-db"
  engine            = "postgres"
  storage_encrypted = false
}`,
  },
  {
    preset: "k8s_privileged_clusterrole",
    label: "K8s Privileged Pod + Wildcard ClusterRole",
    artifact_type: "KUBERNETES_YAML",
    environment_name: "eks-payments-cluster",
    badge: "Kubernetes YAML",
    sample_content: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-debug-agent
  namespace: payments
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: debug-sidecar
          image: ghcr.io/cloudguard/debug-agent:1.4.0
          securityContext:
            privileged: true
            runAsUser: 0
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: payments-wildcard-admin
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]`,
  },
  {
    preset: "iam_wildcard_privesc",
    label: "IAM PassRole Privilege Escalation",
    artifact_type: "AWS_IAM_POLICY",
    environment_name: "ci-deployer-iam-role",
    badge: "IAM JSON",
    sample_content: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DeployerPassRole",
      "Effect": "Allow",
      "Action": ["iam:PassRole", "lambda:CreateFunction"],
      "Resource": "*"
    }
  ]
}`,
  },
  {
    preset: "guardduty_root_alert_eml",
    label: "GuardDuty Root Login Alert (.eml)",
    artifact_type: "CLOUD_ALERT_EML",
    environment_name: "aws-org-root-security",
    badge: "RFC-5322 .eml",
    sample_content: `From: guardduty-notifications@amazonaws.com
To: secops@cloudguard.io
Subject: [CRITICAL] GuardDuty Finding: UnauthorizedAccess:IAMUser/RootConsoleLogin
Date: Mon, 14 Dec 2026 04:12:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

AWS Account ID: 492018475612
EventName: ConsoleLogin
Principal ARN: arn:aws:iam::492018475612:root
MFA Used: No
Source IP Address: 185.220.101.47
Description: Root account console login detected without MFA from Tor exit node.`,
  },
  {
    preset: "hardened_terraform_vpc",
    label: "Hardened Terraform VPC",
    artifact_type: "TERRAFORM_HCL",
    environment_name: "prod-kms-hardened-vpc",
    badge: "CIS Baseline",
    sample_content: `resource "aws_s3_bucket" "audit_archive" {
  bucket = "cloudguard-prod-audit-archive"
  acl    = "private"
}

resource "aws_s3_bucket_public_access_block" "audit_archive_pab" {
  bucket                  = aws_s3_bucket.audit_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_archive_sse" {
  bucket = aws_s3_bucket.audit_archive.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = "arn:aws:kms:us-east-1:492018475612:key/hardened-cmk"
    }
  }
}

resource "aws_db_instance" "ledger_db" {
  identifier        = "prod-ledger-db"
  engine            = "postgres"
  storage_encrypted = true
}`,
  },
];
