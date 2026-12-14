"""Multi-engine CSPM policy evaluator and RFC-5322 cloud alert parser.

Combines architectural patterns from:
- Checkov: Terraform HCL block & Kubernetes YAML manifest policy checks
- Prowler: CIS AWS v3 / CIS Kubernetes v1.8 compliance scoring & blast-radius mapping
- mail-parser: RFC-5322 email.policy.default MIME extraction for cloud alerts
"""

from __future__ import annotations

import email
import email.policy
import json
import re
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

RULES_PATH = Path(__file__).resolve().parent / "cis_rules.yaml"

DEFAULT_SEVERITY_WEIGHTS: dict[str, float] = {
    "CRITICAL": 25.0,
    "HIGH": 15.0,
    "MEDIUM": 8.0,
    "LOW": 3.0,
}

DEFAULT_BLAST_MULTIPLIERS: dict[str, float] = {
    "ROOT_ACCOUNT_COMPROMISE": 1.40,
    "CLUSTER_ADMIN_ESCALATION": 1.35,
    "ACCOUNT_WIDE_WILDCARD": 1.30,
    "PUBLIC_INTERNET": 1.25,
    "UNENCRYPTED_DATA_AT_REST": 1.15,
}


@dataclass(slots=True)
class FindingResult:
    """Normalized CSPM misconfiguration or alert finding produced by an engine."""

    rule_id: str
    framework: str
    severity: str
    resource_identifier: str
    title: str
    blast_radius: str
    evidence_snippet: str
    remediation_patch: str
    status: str = "OPEN"


@dataclass(slots=True)
class AuditResult:
    """Aggregate posture output for a CloudGuard CSPM audit."""

    artifact_type: str
    compliance_score: float
    cis_status: str
    critical_count: int
    high_count: int
    medium_count: int
    scan_duration_ms: float
    findings: list[FindingResult] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@lru_cache(maxsize=1)
def load_cis_catalog() -> dict[str, Any]:
    """Load and cache the declarative CIS benchmark rule catalog from YAML."""
    with RULES_PATH.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data or {}


def calculate_compliance_posture(
    findings: list[Any],
    pass_threshold: float = 80.0,
) -> tuple[float, str, int, int, int]:
    """Calculate CIS compliance score (0-100), posture status, and open severity counts.

    Only findings with status == 'OPEN' reduce the compliance score; 'REMEDIATED' and
    'SUPPRESSED' findings do not penalize the environment posture.
    """
    catalog = load_cis_catalog()
    sev_weights: dict[str, float] = catalog.get(
        "severity_weights", DEFAULT_SEVERITY_WEIGHTS
    )
    blast_mults: dict[str, float] = catalog.get(
        "blast_radius_multipliers", DEFAULT_BLAST_MULTIPLIERS
    )

    total_penalty = 0.0
    critical_count = 0
    high_count = 0
    medium_count = 0

    for item in findings:
        status = getattr(item, "status", "OPEN") if not isinstance(item, dict) else item.get("status", "OPEN")
        if status != "OPEN":
            continue

        severity = getattr(item, "severity", "MEDIUM") if not isinstance(item, dict) else item.get("severity", "MEDIUM")
        blast_radius = (
            getattr(item, "blast_radius", "PUBLIC_INTERNET")
            if not isinstance(item, dict)
            else item.get("blast_radius", "PUBLIC_INTERNET")
        )

        if severity == "CRITICAL":
            critical_count += 1
        elif severity == "HIGH":
            high_count += 1
        elif severity == "MEDIUM":
            medium_count += 1

        weight = float(sev_weights.get(severity, 8.0))
        multiplier = float(blast_mults.get(blast_radius, 1.0))
        total_penalty += weight * multiplier

    compliance_score = round(max(0.0, min(100.0, 100.0 - total_penalty)), 2)

    if compliance_score >= pass_threshold and critical_count == 0:
        cis_status = "COMPLIANT"
    elif compliance_score >= 50.0 and critical_count <= 1:
        cis_status = "DRIFT_DETECTED"
    else:
        cis_status = "NON_COMPLIANT"

    return compliance_score, cis_status, critical_count, high_count, medium_count


# ---------------------------------------------------------------------------
# Engine 1: Terraform HCL Policy Evaluator (Checkov-inspired)
# ---------------------------------------------------------------------------

_TF_RESOURCE_HEADER_RE = re.compile(
    r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{',
    re.MULTILINE,
)


def _extract_brace_block(text: str, open_brace_idx: int) -> tuple[str, int]:
    """Extract the full body inside matching curly braces starting at open_brace_idx."""
    depth = 0
    in_string = False
    escape = False
    for idx in range(open_brace_idx, len(text)):
        ch = text[idx]
        if escape:
            escape = False
            continue
        if ch == "\\" and in_string:
            escape = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx + 1 : idx], idx + 1
    return text[open_brace_idx + 1 :], len(text)


def _extract_tf_resources(content: str) -> list[tuple[str, str, str]]:
    """Return list of (resource_type, resource_name, body) tuples from HCL."""
    resources: list[tuple[str, str, str]] = []
    pos = 0
    while pos < len(content):
        match = _TF_RESOURCE_HEADER_RE.search(content, pos)
        if not match:
            break
        res_type, res_name = match.group(1), match.group(2)
        open_idx = match.end() - 1
        body, next_pos = _extract_brace_block(content, open_idx)
        resources.append((res_type, res_name, body))
        pos = next_pos
    return resources


def _extract_subblocks(body: str, block_name: str) -> list[str]:
    """Extract named HCL sub-blocks (e.g., ingress, metadata_options)."""
    pattern = re.compile(rf"\b{re.escape(block_name)}\s*\{{", re.MULTILINE)
    blocks: list[str] = []
    pos = 0
    while pos < len(body):
        match = pattern.search(body, pos)
        if not match:
            break
        open_idx = match.end() - 1
        sub_body, next_pos = _extract_brace_block(body, open_idx)
        blocks.append(sub_body)
        pos = next_pos
    return blocks


def audit_terraform_hcl(content: str) -> list[FindingResult]:
    """Evaluate Terraform HCL against CIS AWS v3 & Well-Architected guardrails."""
    findings: list[FindingResult] = []
    resources = _extract_tf_resources(content)

    s3_public_blocks: set[str] = set()
    s3_encrypted_buckets: set[str] = set()

    for res_type, res_name, body in resources:
        if res_type == "aws_s3_bucket_public_access_block":
            bucket_ref = re.search(r"bucket\s*=\s*aws_s3_bucket\.([A-Za-z0-9_-]+)", body)
            if bucket_ref:
                s3_public_blocks.add(bucket_ref.group(1))
        elif res_type == "aws_s3_bucket_server_side_encryption_configuration":
            bucket_ref = re.search(r"bucket\s*=\s*aws_s3_bucket\.([A-Za-z0-9_-]+)", body)
            if bucket_ref:
                s3_encrypted_buckets.add(bucket_ref.group(1))

    for res_type, res_name, body in resources:
        res_id = f"{res_type}.{res_name}"

        # 1. Public S3 ACLs & Public Access Block disabled
        if res_type in ("aws_s3_bucket", "aws_s3_bucket_acl"):
            acl_match = re.search(
                r'acl\s*=\s*"(public-read|public-read-write|authenticated-read)"',
                body,
            )
            if acl_match:
                bucket_target = res_name if res_type == "aws_s3_bucket" else "target_bucket"
                findings.append(
                    FindingResult(
                        rule_id="CIS-AWS-2.1.5",
                        framework="CIS_AWS_V3",
                        severity="CRITICAL",
                        resource_identifier=res_id,
                        title=f"S3 bucket exposes public ACL ({acl_match.group(1)})",
                        blast_radius="PUBLIC_INTERNET",
                        evidence_snippet=f'{res_id}: acl = "{acl_match.group(1)}"',
                        remediation_patch=(
                            f'resource "aws_s3_bucket_acl" "{bucket_target}_acl" {{\n'
                            f"  bucket = aws_s3_bucket.{bucket_target}.id\n"
                            f'  acl    = "private"\n'
                            f"}}\n\n"
                            f'resource "aws_s3_bucket_public_access_block" "{bucket_target}_pab" {{\n'
                            f"  bucket                  = aws_s3_bucket.{bucket_target}.id\n"
                            f"  block_public_acls       = true\n"
                            f"  block_public_policy     = true\n"
                            f"  ignore_public_acls      = true\n"
                            f"  restrict_public_buckets = true\n"
                            f"}}"
                        ),
                    )
                )

            if res_type == "aws_s3_bucket":
                has_inline_sse = "server_side_encryption_configuration" in body
                if not has_inline_sse and res_name not in s3_encrypted_buckets:
                    findings.append(
                        FindingResult(
                            rule_id="CIS-AWS-2.1.1",
                            framework="CIS_AWS_V3",
                            severity="MEDIUM",
                            resource_identifier=res_id,
                            title="S3 bucket lacks server-side KMS encryption configuration",
                            blast_radius="UNENCRYPTED_DATA_AT_REST",
                            evidence_snippet=f"{res_id}: missing server_side_encryption_configuration",
                            remediation_patch=(
                                f'resource "aws_s3_bucket_server_side_encryption_configuration" "{res_name}_sse" {{\n'
                                f"  bucket = aws_s3_bucket.{res_name}.id\n"
                                f"  rule {{\n"
                                f"    apply_server_side_encryption_by_default {{\n"
                                f'      sse_algorithm     = "aws:kms"\n'
                                f"      kms_master_key_id = aws_kms_key.cloudguard_cmk.arn\n"
                                f"    }}\n"
                                f"    bucket_key_enabled = true\n"
                                f"  }}\n"
                                f"}}"
                            ),
                        )
                    )

        if res_type == "aws_s3_bucket_public_access_block":
            false_flags = re.findall(
                r"(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false",
                body,
            )
            if false_flags:
                findings.append(
                    FindingResult(
                        rule_id="CIS-AWS-2.1.5",
                        framework="CIS_AWS_V3",
                        severity="CRITICAL",
                        resource_identifier=res_id,
                        title="S3 Public Access Block has public-exposure protections disabled",
                        blast_radius="PUBLIC_INTERNET",
                        evidence_snippet=f"{res_id}: {', '.join(f'{flag} = false' for flag in false_flags)}",
                        remediation_patch=(
                            f'resource "aws_s3_bucket_public_access_block" "{res_name}" {{\n'
                            f"  bucket                  = aws_s3_bucket.target.id\n"
                            f"  block_public_acls       = true\n"
                            f"  block_public_policy     = true\n"
                            f"  ignore_public_acls      = true\n"
                            f"  restrict_public_buckets = true\n"
                            f"}}"
                        ),
                    )
                )

        # 2. Unencrypted RDS / EBS volumes
        if res_type in ("aws_db_instance", "aws_ebs_volume"):
            enc_false = re.search(r"storage_encrypted\s*=\s*false", body)
            enc_true = re.search(r"storage_encrypted\s*=\s*true", body)
            if enc_false or not enc_true:
                evidence = (
                    f"{res_id}: storage_encrypted = false"
                    if enc_false
                    else f"{res_id}: storage_encrypted not enabled"
                )
                findings.append(
                    FindingResult(
                        rule_id="CIS-AWS-2.3.1",
                        framework="CIS_AWS_V3",
                        severity="HIGH",
                        resource_identifier=res_id,
                        title=f"{res_type} does not enforce storage encryption at rest",
                        blast_radius="UNENCRYPTED_DATA_AT_REST",
                        evidence_snippet=evidence,
                        remediation_patch=(
                            f'resource "{res_type}" "{res_name}" {{\n'
                            f"  storage_encrypted = true\n"
                            f"  kms_key_id        = aws_kms_key.cloudguard_cmk.arn\n"
                            f"}}"
                        ),
                    )
                )

        # 3. 0.0.0.0/0 SSH (22) or RDP (3389) ingress
        if res_type in ("aws_security_group", "aws_security_group_rule"):
            candidate_blocks = (
                _extract_subblocks(body, "ingress")
                if res_type == "aws_security_group"
                else ([body] if re.search(r'type\s*=\s*"ingress"', body) else [])
            )
            for block in candidate_blocks:
                has_public_cidr = bool(
                    re.search(r'"0\.0\.0\.0/0"|"::/0"', block)
                )
                if not has_public_cidr:
                    continue

                from_match = re.search(r"from_port\s*=\s*(-?\d+)", block)
                to_match = re.search(r"to_port\s*=\s*(-?\d+)", block)
                proto_match = re.search(r'protocol\s*=\s*"([^"]+)"', block)
                from_port = int(from_match.group(1)) if from_match else -1
                to_port = int(to_match.group(1)) if to_match else -1
                proto = proto_match.group(1) if proto_match else "tcp"

                exposes_ssh = from_port <= 22 <= to_port
                exposes_rdp = from_port <= 3389 <= to_port
                exposes_all = proto == "-1" or (from_port == 0 and to_port in (0, 65535))

                if exposes_ssh or exposes_rdp or exposes_all:
                    exposed_ports = []
                    if exposes_ssh or exposes_all:
                        exposed_ports.append("22/SSH")
                    if exposes_rdp or exposes_all:
                        exposed_ports.append("3389/RDP")
                    port_label = ", ".join(exposed_ports)
                    findings.append(
                        FindingResult(
                            rule_id="CIS-AWS-5.2",
                            framework="CIS_AWS_V3",
                            severity="HIGH",
                            resource_identifier=res_id,
                            title=f"Security group permits 0.0.0.0/0 ingress on {port_label}",
                            blast_radius="PUBLIC_INTERNET",
                            evidence_snippet=(
                                f'{res_id}: from_port={from_port}, to_port={to_port}, '
                                f'protocol="{proto}", cidr_blocks=["0.0.0.0/0"]'
                            ),
                            remediation_patch=(
                                f'resource "aws_security_group" "{res_name}" {{\n'
                                f"  ingress {{\n"
                                f'    description = "Restricted corporate bastion access via SSM/VPN"\n'
                                f"    from_port   = 22\n"
                                f"    to_port     = 22\n"
                                f'    protocol    = "tcp"\n'
                                f'    cidr_blocks = ["10.20.0.0/16"]\n'
                                f"  }}\n"
                                f"}}"
                            ),
                        )
                    )

        # 4. IMDSv1 (http_tokens = "optional")
        if res_type in ("aws_instance", "aws_launch_template"):
            tokens_match = re.search(r'http_tokens\s*=\s*"optional"', body)
            if tokens_match:
                findings.append(
                    FindingResult(
                        rule_id="CIS-AWS-5.6",
                        framework="AWS_WELL_ARCHITECTED",
                        severity="MEDIUM",
                        resource_identifier=res_id,
                        title="EC2 metadata service permits IMDSv1 (http_tokens = optional)",
                        blast_radius="PUBLIC_INTERNET",
                        evidence_snippet=f'{res_id}: metadata_options.http_tokens = "optional"',
                        remediation_patch=(
                            f'resource "{res_type}" "{res_name}" {{\n'
                            f"  metadata_options {{\n"
                            f'    http_endpoint               = "enabled"\n'
                            f'    http_tokens                 = "required"\n'
                            f"    http_put_response_hop_limit = 1\n"
                            f"  }}\n"
                            f"}}"
                        ),
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Engine 2: Kubernetes Manifest & RBAC Evaluator (Prowler/Checkov-inspired)
# ---------------------------------------------------------------------------


def _extract_pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    """Locate the PodSpec inside Pod, Deployment, DaemonSet, StatefulSet, Job, or CronJob."""
    kind = doc.get("kind")
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return (
            spec.get("jobTemplate", {})
            .get("spec", {})
            .get("template", {})
            .get("spec")
        )
    template = spec.get("template")
    if isinstance(template, dict):
        return template.get("spec")
    return None


def audit_kubernetes_yaml(content: str) -> list[FindingResult]:
    """Evaluate multi-document Kubernetes YAML manifests and RBAC definitions."""
    findings: list[FindingResult] = []
    documents = [doc for doc in yaml.safe_load_all(content) if isinstance(doc, dict)]

    for doc in documents:
        kind = str(doc.get("kind", "Resource"))
        metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        name = str(metadata.get("name", "unnamed"))
        namespace = metadata.get("namespace")
        res_id = f"{kind}/{namespace}/{name}" if namespace else f"{kind}/{name}"

        # Workload securityContext & host namespace checks
        pod_spec = _extract_pod_spec(doc)
        if isinstance(pod_spec, dict):
            if pod_spec.get("hostNetwork") is True:
                findings.append(
                    FindingResult(
                        rule_id="CIS-K8S-5.2.4",
                        framework="CIS_K8S_V1.8",
                        severity="HIGH",
                        resource_identifier=res_id,
                        title="Pod shares hostNetwork namespace",
                        blast_radius="PUBLIC_INTERNET",
                        evidence_snippet=f"{res_id}: spec.hostNetwork: true",
                        remediation_patch=yaml.safe_dump(
                            {
                                "apiVersion": doc.get("apiVersion", "apps/v1"),
                                "kind": kind,
                                "metadata": {"name": name, **({"namespace": namespace} if namespace else {})},
                                "spec": {
                                    "hostNetwork": False,
                                    "hostPID": False,
                                    "hostIPC": False,
                                },
                            },
                            sort_keys=False,
                        ).strip(),
                    )
                )

            pod_sc = pod_spec.get("securityContext")
            if isinstance(pod_sc, dict) and pod_sc.get("runAsUser") == 0:
                findings.append(
                    FindingResult(
                        rule_id="CIS-K8S-5.2.6",
                        framework="CIS_K8S_V1.8",
                        severity="HIGH",
                        resource_identifier=res_id,
                        title="Pod securityContext runs workloads as UID 0 (root)",
                        blast_radius="CLUSTER_ADMIN_ESCALATION",
                        evidence_snippet=f"{res_id}: spec.securityContext.runAsUser: 0",
                        remediation_patch=(
                            "securityContext:\n"
                            "  runAsNonRoot: true\n"
                            "  runAsUser: 10001\n"
                            "  fsGroup: 10001\n"
                            "  seccompProfile:\n"
                            "    type: RuntimeDefault"
                        ),
                    )
                )

            containers: list[dict[str, Any]] = []
            for key in ("containers", "initContainers", "ephemeralContainers"):
                items = pod_spec.get(key)
                if isinstance(items, list):
                    containers.extend(c for c in items if isinstance(c, dict))

            for container in containers:
                cname = container.get("name", "container")
                c_sc = container.get("securityContext")
                if not isinstance(c_sc, dict):
                    continue

                if c_sc.get("privileged") is True:
                    findings.append(
                        FindingResult(
                            rule_id="CIS-K8S-5.2.1",
                            framework="CIS_K8S_V1.8",
                            severity="CRITICAL",
                            resource_identifier=f"{res_id}[{cname}]",
                            title=f"Container '{cname}' runs in privileged mode (privileged: true)",
                            blast_radius="CLUSTER_ADMIN_ESCALATION",
                            evidence_snippet=f"{res_id} container '{cname}': securityContext.privileged: true",
                            remediation_patch=(
                                f"name: {cname}\n"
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
                        )
                    )

                if c_sc.get("runAsUser") == 0:
                    findings.append(
                        FindingResult(
                            rule_id="CIS-K8S-5.2.6",
                            framework="CIS_K8S_V1.8",
                            severity="HIGH",
                            resource_identifier=f"{res_id}[{cname}]",
                            title=f"Container '{cname}' explicitly runs as root (runAsUser: 0)",
                            blast_radius="CLUSTER_ADMIN_ESCALATION",
                            evidence_snippet=f"{res_id} container '{cname}': securityContext.runAsUser: 0",
                            remediation_patch=(
                                f"name: {cname}\n"
                                "securityContext:\n"
                                "  runAsNonRoot: true\n"
                                "  runAsUser: 10001\n"
                                "  allowPrivilegeEscalation: false\n"
                                "  capabilities:\n"
                                "    drop:\n"
                                "      - ALL"
                            ),
                        )
                    )

        # RBAC ClusterRole / Role wildcard check
        if kind in ("ClusterRole", "Role"):
            rules = doc.get("rules")
            if isinstance(rules, list):
                for idx, rule in enumerate(rules):
                    if not isinstance(rule, dict):
                        continue
                    verbs = rule.get("verbs") or []
                    resources = rule.get("resources") or []
                    api_groups = rule.get("apiGroups") or []
                    has_wildcard = (
                        "*" in verbs or "*" in resources or "*" in api_groups
                    )
                    if has_wildcard:
                        findings.append(
                            FindingResult(
                                rule_id="CIS-K8S-5.1.3",
                                framework="CIS_K8S_V1.8",
                                severity="CRITICAL",
                                resource_identifier=res_id,
                                title=f"{kind} '{name}' grants wildcard RBAC permissions",
                                blast_radius="CLUSTER_ADMIN_ESCALATION",
                                evidence_snippet=(
                                    f"{res_id} rules[{idx}]: apiGroups={api_groups}, "
                                    f"resources={resources}, verbs={verbs}"
                                ),
                                remediation_patch=yaml.safe_dump(
                                    {
                                        "apiVersion": "rbac.authorization.k8s.io/v1",
                                        "kind": kind,
                                        "metadata": {
                                            "name": name,
                                            **({"namespace": namespace} if namespace else {}),
                                        },
                                        "rules": [
                                            {
                                                "apiGroups": ["", "apps"],
                                                "resources": ["pods", "deployments"],
                                                "verbs": ["get", "list", "watch"],
                                            }
                                        ],
                                    },
                                    sort_keys=False,
                                ).strip(),
                            )
                        )
                        break

    return findings


# ---------------------------------------------------------------------------
# Engine 3: AWS IAM Least-Privilege & Privilege-Escalation Graph Analyzer
# ---------------------------------------------------------------------------

_PRIVESC_EXEC_ACTIONS = {
    "lambda:createfunction",
    "lambda:invokefunction",
    "ec2:runinstances",
    "ecs:runtask",
    "glue:createdevendpoint",
    "cloudformation:createstack",
}

_DIRECT_IAM_ESCALATION_ACTIONS = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:addusertogroup",
    "iam:createaccesskey",
}


def _to_list(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [str(item) for item in val]
    return []


def _has_mfa_condition(condition: Any) -> bool:
    if not isinstance(condition, dict):
        return False
    serialized = json.dumps(condition).lower()
    return "aws:multifactorauthpresent" in serialized and "true" in serialized


def audit_iam_policy(content: str) -> list[FindingResult]:
    """Analyze AWS IAM JSON policy for wildcard admin rights & priv-esc chains."""
    policy = json.loads(content)
    if not isinstance(policy, dict):
        raise TypeError("IAM policy JSON must be an object.")

    raw_statements = policy.get("Statement", [])
    statements = raw_statements if isinstance(raw_statements, list) else [raw_statements]

    findings: list[FindingResult] = []
    all_allow_actions: set[str] = set()
    passrole_sids: list[str] = []
    exec_sids: list[str] = []

    for idx, stmt in enumerate(statements):
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue

        sid = str(stmt.get("Sid") or f"Statement[{idx}]")
        actions = _to_list(stmt.get("Action"))
        resources = _to_list(stmt.get("Resource"))
        actions_lower = {a.lower() for a in actions}
        all_allow_actions.update(actions_lower)

        # 1. Wildcard Admin (* / *)
        has_admin_action = any(a in ("*", "*:*") for a in actions_lower)
        has_admin_resource = any(r == "*" for r in resources)
        if has_admin_action and has_admin_resource:
            findings.append(
                FindingResult(
                    rule_id="IAM-PRIV-ESC-001",
                    framework="CIS_AWS_V3",
                    severity="CRITICAL",
                    resource_identifier=f"iam:policy/{sid}",
                    title=f"IAM statement '{sid}' grants full administrative wildcard (*:*)",
                    blast_radius="ACCOUNT_WIDE_WILDCARD",
                    evidence_snippet=f'{sid}: Effect=Allow, Action={actions}, Resource={resources}',
                    remediation_patch=json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": f"{sid}Scoped",
                                    "Effect": "Allow",
                                    "Action": ["ec2:DescribeInstances", "s3:ListAllMyBuckets"],
                                    "Resource": "arn:aws:s3:::approved-audit-bucket/*",
                                    "Condition": {
                                        "Bool": {"aws:MultiFactorAuthPresent": "true"}
                                    },
                                }
                            ],
                        },
                        indent=2,
                    ),
                )
            )

        if "iam:passrole" in actions_lower or "iam:*" in actions_lower:
            passrole_sids.append(sid)
        if actions_lower.intersection(_PRIVESC_EXEC_ACTIONS):
            exec_sids.append(sid)

        direct_hits = sorted(actions_lower.intersection(_DIRECT_IAM_ESCALATION_ACTIONS))
        if direct_hits and has_admin_resource:
            findings.append(
                FindingResult(
                    rule_id="IAM-PRIV-ESC-002",
                    framework="NIST_800_53",
                    severity="CRITICAL",
                    resource_identifier=f"iam:policy/{sid}",
                    title=f"Direct IAM privilege-escalation permissions on wildcard resource ({', '.join(direct_hits)})",
                    blast_radius="ACCOUNT_WIDE_WILDCARD",
                    evidence_snippet=f"{sid}: actions={direct_hits}, Resource={resources}",
                    remediation_patch=json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "LeastPrivilegeReadOnly",
                                    "Effect": "Allow",
                                    "Action": ["iam:GetRole", "iam:GetPolicy"],
                                    "Resource": "arn:aws:iam::123456789012:role/app-*",
                                }
                            ],
                        },
                        indent=2,
                    ),
                )
            )

        # 3. Missing MFA Condition on sensitive Allow statements
        sensitive = has_admin_action or any(
            a.startswith(("iam:", "sts:", "kms:", "ec2:", "lambda:", "s3:*"))
            for a in actions_lower
        )
        if sensitive and not _has_mfa_condition(stmt.get("Condition")):
            findings.append(
                FindingResult(
                    rule_id="CIS-AWS-1.10",
                    framework="CIS_AWS_V3",
                    severity="MEDIUM",
                    resource_identifier=f"iam:policy/{sid}",
                    title=f"Privileged IAM statement '{sid}' lacks MFA enforcement condition",
                    blast_radius="ROOT_ACCOUNT_COMPROMISE",
                    evidence_snippet=f"{sid}: missing Condition Bool aws:MultiFactorAuthPresent=true",
                    remediation_patch=json.dumps(
                        {
                            "Sid": sid,
                            "Effect": "Allow",
                            "Action": actions,
                            "Resource": resources,
                            "Condition": {
                                "Bool": {"aws:MultiFactorAuthPresent": "true"}
                            },
                        },
                        indent=2,
                    ),
                )
            )

    # 2. Cross-statement or intra-statement iam:PassRole + compute/serverless privilege escalation
    matched_exec = sorted(all_allow_actions.intersection(_PRIVESC_EXEC_ACTIONS))
    if ("iam:passrole" in all_allow_actions or "iam:*" in all_allow_actions) and matched_exec:
        findings.append(
            FindingResult(
                rule_id="IAM-PRIV-ESC-002",
                framework="NIST_800_53",
                severity="CRITICAL",
                resource_identifier="iam:policy/PassRoleEscalationGraph",
                title=(
                    "Privilege-escalation chain detected: iam:PassRole combined with "
                    + ", ".join(matched_exec)
                ),
                blast_radius="ACCOUNT_WIDE_WILDCARD",
                evidence_snippet=(
                    f"PassRole in {passrole_sids} + execution actions {matched_exec} in {exec_sids}"
                ),
                remediation_patch=json.dumps(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Sid": "ScopedPassRoleForApprovedService",
                                "Effect": "Allow",
                                "Action": "iam:PassRole",
                                "Resource": "arn:aws:iam::123456789012:role/scoped-lambda-exec-role",
                                "Condition": {
                                    "StringEquals": {
                                        "iam:PassedToService": "lambda.amazonaws.com"
                                    }
                                },
                            }
                        ],
                    },
                    indent=2,
                ),
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Engine 4: RFC-5322 Cloud Security Alert .eml Parser (mail-parser-inspired)
# ---------------------------------------------------------------------------

_ACCOUNT_ID_RE = re.compile(r"\b(\d{12})\b")
_ARN_RE = re.compile(r"(arn:aws:[a-z0-9-]+::\d{12}:[A-Za-z0-9_+=,.@/-]+)")
_IP_RE = re.compile(r"\b((?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?))\b")
_BUCKET_RE = re.compile(
    r"(?:(?:bucket\s+name|bucket_name|bucket)\s*[:=]\s*[\"']?|arn:aws:s3:::)([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])",
    re.IGNORECASE,
)
_TRAIL_RE = re.compile(
    r"(?:(?:trail\s+name|trail_name|trail)\s*[:=]\s*[\"']?|arn:aws:cloudtrail:[^:]+:\d{12}:trail/)([A-Za-z0-9._-]+)",
    re.IGNORECASE,
)


def _extract_email_body(msg: email.message.EmailMessage) -> str:
    """Walk MIME parts cleanly with email.policy.default to extract full alert text."""
    chunks: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype in ("text/plain", "application/json"):
                try:
                    chunks.append(part.get_content())
                except (KeyError, TypeError, LookupError, UnicodeDecodeError):
                    payload = part.get_payload(decode=True)
                    if isinstance(payload, bytes):
                        chunks.append(payload.decode("utf-8", errors="replace"))
            elif ctype == "text/html" and not chunks:
                try:
                    html = part.get_content()
                except (KeyError, TypeError, LookupError, UnicodeDecodeError):
                    payload = part.get_payload(decode=True)
                    html = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else ""
                chunks.append(re.sub(r"<[^>]+>", " ", str(html)))
    else:
        try:
            chunks.append(str(msg.get_content()))
        except (KeyError, TypeError, LookupError, UnicodeDecodeError):
            payload = msg.get_payload(decode=True)
            if isinstance(payload, bytes):
                chunks.append(payload.decode("utf-8", errors="replace"))
    return "\n".join(chunks).strip()


def audit_cloud_alert_eml(raw_eml: bytes | str) -> tuple[list[FindingResult], dict[str, Any]]:
    """Parse RFC-5322 AWS GuardDuty / SecurityHub / CloudTrail email notifications."""
    if isinstance(raw_eml, bytes):
        msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_eml)
    else:
        msg = email.parser.Parser(policy=email.policy.default).parsestr(raw_eml)

    subject = str(msg.get("Subject", "(no subject)"))
    sender = str(msg.get("From", "unknown-sender"))
    date_hdr = str(msg.get("Date", ""))
    body = _extract_email_body(msg)
    combined = f"Subject: {subject}\nFrom: {sender}\n{body}"
    combined_lower = combined.lower()

    account_match = _ACCOUNT_ID_RE.search(combined)
    arn_match = _ARN_RE.search(combined)
    ip_matches = _IP_RE.findall(combined)
    bucket_match = _BUCKET_RE.search(combined)
    trail_match = _TRAIL_RE.search(combined)

    account_id = account_match.group(1) if account_match else "000000000000"
    principal_arn = (
        arn_match.group(1) if arn_match else f"arn:aws:iam::{account_id}:root"
    )
    source_ip = ip_matches[0] if ip_matches else "0.0.0.0"
    bucket_name = bucket_match.group(1) if bucket_match else "exposed-s3-bucket"
    trail_name = trail_match.group(1) if trail_match else "org-security-trail"

    extracted_meta = {
        "subject": subject,
        "from": sender,
        "date": date_hdr,
        "aws_account_id": account_id,
        "principal_arn": principal_arn,
        "source_ip": source_ip,
    }

    findings: list[FindingResult] = []

    # 1. GuardDuty / CloudTrail Root Login without MFA
    if "root" in combined_lower and any(
        kw in combined_lower
        for kw in ("consolelogin", "login", "mfa", "guardduty", "unauthorizedaccess")
    ):
        findings.append(
            FindingResult(
                rule_id="GUARDDUTY-ROOT-LOGIN",
                framework="CIS_AWS_V3",
                severity="CRITICAL",
                resource_identifier=principal_arn,
                title=f"Root account console login detected without MFA from {source_ip}",
                blast_radius="ROOT_ACCOUNT_COMPROMISE",
                evidence_snippet=(
                    f"Subject: {subject} | Account: {account_id} | "
                    f"Principal: {principal_arn} | SourceIP: {source_ip}"
                ),
                remediation_patch=(
                    f"# 1. Revoke active sessions and block source IP {source_ip} in AWS WAF / NACL\n"
                    f"aws iam create-virtual-mfa-device --virtual-mfa-device-name root-hardware-mfa "
                    f"--outfile /tmp/root-mfa-qr.png --bootstrap-method QRCodePNG\n"
                    f"aws iam update-account-password-policy --minimum-password-length 16 "
                    f"--require-symbols --require-numbers --require-uppercase-characters\n"
                    f"# 2. Attach Organizations SCP denying root actions in account {account_id}\n"
                    f"aws organizations attach-policy --policy-id p-deny-root --target-id {account_id}"
                ),
            )
        )

    # 2. CloudTrail StopLogging / DeleteTrail tampering
    if any(
        kw in combined_lower
        for kw in ("stoplogging", "deletetrail", "updatetrail", "cloudtrail logging disabled")
    ):
        findings.append(
            FindingResult(
                rule_id="CIS-AWS-3.1-TAMPER",
                framework="NIST_800_53",
                severity="CRITICAL",
                resource_identifier=f"arn:aws:cloudtrail:us-east-1:{account_id}:trail/{trail_name}",
                title=f"CloudTrail tampering detected on trail '{trail_name}'",
                blast_radius="ROOT_ACCOUNT_COMPROMISE",
                evidence_snippet=(
                    f"Subject: {subject} | Account: {account_id} | Trail: {trail_name} | "
                    f"Actor: {principal_arn} | SourceIP: {source_ip}"
                ),
                remediation_patch=(
                    f"# Restore CloudTrail logging and quarantine actor principal immediately\n"
                    f"aws cloudtrail start-logging --name {trail_name}\n"
                    f"aws cloudtrail update-trail --name {trail_name} --is-multi-region-trail --enable-log-file-validation\n"
                    f"aws iam put-user-policy --user-name compromised-actor --policy-name EmergencyDenyAll "
                    f"--policy-document '{{\"Version\":\"2012-10-17\",\"Statement\":[{{\"Effect\":\"Deny\",\"Action\":\"*\",\"Resource\":\"*\"}}]}}'"
                ),
            )
        )

    # 3. S3 Bucket Policy Public Exposure Alert
    if "s3" in combined_lower and any(
        kw in combined_lower
        for kw in ("public", "putbucketpolicy", "allusers", "public-read")
    ):
        findings.append(
            FindingResult(
                rule_id="GUARDDUTY-S3-PUBLIC-EXPOSURE",
                framework="CIS_AWS_V3",
                severity="HIGH",
                resource_identifier=f"arn:aws:s3:::{bucket_name}",
                title=f"S3 bucket '{bucket_name}' policy exposed objects publicly",
                blast_radius="PUBLIC_INTERNET",
                evidence_snippet=(
                    f"Subject: {subject} | Account: {account_id} | Bucket: {bucket_name} | "
                    f"Actor: {principal_arn} | SourceIP: {source_ip}"
                ),
                remediation_patch=(
                    f"# Immediately lock down S3 bucket '{bucket_name}' public access\n"
                    f"aws s3api put-public-access-block --bucket {bucket_name} "
                    f"--public-access-block-configuration "
                    f"BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true\n"
                    f"aws s3api delete-bucket-policy --bucket {bucket_name}"
                ),
            )
        )

    return findings, extracted_meta


# ---------------------------------------------------------------------------
# Unified Dispatcher & Built-in Presets
# ---------------------------------------------------------------------------

PRESET_ARTIFACTS: dict[str, dict[str, str]] = {
    "aws_public_s3_sg": {
        "environment_name": "prod-aws-storage-net",
        "artifact_type": "TERRAFORM_HCL",
        "content": """
resource "aws_s3_bucket" "customer_datalake" {
  bucket = "cloudguard-prod-customer-datalake"
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "customer_datalake_pab" {
  bucket                  = aws_s3_bucket.customer_datalake.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_security_group" "bastion_ingress" {
  name        = "prod-bastion-sg"
  description = "Legacy SSH access"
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
  instance_class    = "db.t4g.medium"
  storage_encrypted = false
}

resource "aws_instance" "edge_proxy" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.medium"
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}
""".strip(),
    },
    "k8s_privileged_clusterrole": {
        "environment_name": "eks-payments-cluster",
        "artifact_type": "KUBERNETES_YAML",
        "content": """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-debug-agent
  namespace: payments
spec:
  replicas: 1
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
    verbs: ["*"]
""".strip(),
    },
    "iam_wildcard_privesc": {
        "environment_name": "ci-deployer-iam-role",
        "artifact_type": "AWS_IAM_POLICY",
        "content": json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DeployerPassRole",
                        "Effect": "Allow",
                        "Action": ["iam:PassRole", "lambda:CreateFunction"],
                        "Resource": "*",
                    }
                ],
            },
            indent=2,
        ),
    },
    "guardduty_root_alert_eml": {
        "environment_name": "aws-org-root-security",
        "artifact_type": "CLOUD_ALERT_EML",
        "content": (
            "From: guardduty-notifications@amazonaws.com\n"
            "To: secops@cloudguard.io\n"
            "Subject: [CRITICAL] GuardDuty Finding: UnauthorizedAccess:IAMUser/RootConsoleLogin\n"
            "Date: Mon, 14 Dec 2026 04:12:00 +0000\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "AWS Account ID: 492018475612\n"
            "EventName: ConsoleLogin\n"
            "Principal ARN: arn:aws:iam::492018475612:root\n"
            "MFA Used: No\n"
            "Source IP Address: 185.220.101.47\n"
            "Description: Root account console login detected without MFA from Tor exit node.\n"
        ),
    },
    "hardened_terraform_vpc": {
        "environment_name": "prod-kms-hardened-vpc",
        "artifact_type": "TERRAFORM_HCL",
        "content": """
resource "aws_s3_bucket" "audit_archive" {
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

resource "aws_security_group" "private_https" {
  name = "prod-private-https-sg"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}

resource "aws_db_instance" "ledger_db" {
  identifier        = "prod-ledger-db"
  engine            = "postgres"
  storage_encrypted = true
}

resource "aws_instance" "hardened_worker" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.medium"
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}
""".strip(),
    },
}


def get_preset(preset_name: str) -> dict[str, str]:
    """Retrieve a built-in realistic audit preset by name."""
    if preset_name not in PRESET_ARTIFACTS:
        valid = ", ".join(sorted(PRESET_ARTIFACTS.keys()))
        raise ValueError(f"Unknown preset '{preset_name}'. Valid presets: {valid}")
    return PRESET_ARTIFACTS[preset_name]


def audit_artifact(
    artifact_type: str,
    content: str | bytes,
    pass_threshold: float = 80.0,
) -> AuditResult:
    """Dispatch an artifact payload to the appropriate CSPM engine and compute posture."""
    started = time.perf_counter()
    metadata: dict[str, Any] = {}

    if artifact_type == "TERRAFORM_HCL":
        text = content.decode("utf-8", errors="replace") if isinstance(content, bytes) else content
        findings = audit_terraform_hcl(text)
    elif artifact_type == "KUBERNETES_YAML":
        text = content.decode("utf-8", errors="replace") if isinstance(content, bytes) else content
        findings = audit_kubernetes_yaml(text)
    elif artifact_type == "AWS_IAM_POLICY":
        text = content.decode("utf-8", errors="replace") if isinstance(content, bytes) else content
        findings = audit_iam_policy(text)
    elif artifact_type == "CLOUD_ALERT_EML":
        findings, metadata = audit_cloud_alert_eml(content)
    else:
        raise ValueError(f"Unsupported artifact_type: {artifact_type}")

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    score, status, crit, high, med = calculate_compliance_posture(
        findings, pass_threshold=pass_threshold
    )
    return AuditResult(
        artifact_type=artifact_type,
        compliance_score=score,
        cis_status=status,
        critical_count=crit,
        high_count=high,
        medium_count=med,
        scan_duration_ms=elapsed_ms,
        findings=findings,
        metadata=metadata,
    )
