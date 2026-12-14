# CloudGuard Threat Model (STRIDE)

This threat model analyzes **CloudGuard**, an automated CSPM, IaC Misconfiguration, Kubernetes RBAC Drift, and RFC-5322 Cloud Alert control plane.

## 1. System Trust Boundaries

```
Untrusted Inputs (HCL / YAML / IAM JSON / .eml)
        │
        ▼  [Boundary 1: FastAPI Ingress & Input Validation]
  CloudGuard Policy Engines (auditor.py)
        │
        ▼  [Boundary 2: Persistence & Cache Layer]
  PostgreSQL 16 (Audit Scans & Findings) + Redis 7 (Score Cache)
        │
        ▼  [Boundary 3: Operator Control Plane]
  React CSPM Console (Port 5173) ──▶ PATCH /api/v1/findings/{id}
```

## 2. STRIDE Threat Analysis & Mitigations

| Category | Threat Vector | Impact | Control / Mitigation in CloudGuard |
| --- | --- | --- | --- |
| **Spoofing** | Forged `.eml` cloud alerts spoofing AWS GuardDuty or CloudTrail sender headers to trigger false incident containment. | Misleading alerts or alert fatigue for SecOps responders. | `audit_cloud_alert_eml` parses MIME headers via `email.policy.default` without executing attachments or scripts; extracted Account IDs, ARNs, and Source IPs are surfaced as `evidence_snippet` and `alert_metadata` for operator verification prior to executing AWS CLI containment commands. |
| **Tampering** | Malicious modification of finding status (`OPEN` -> `REMEDIATED` / `SUPPRESSED`) or tampering with persisted CIS compliance scores. | Hidden critical security drift (`NON_COMPLIANT` masked as `COMPLIANT`). | Finding mutations go through typed Pydantic validation (`FindingStatusUpdate`) and force deterministic server-side posture recalculation via `calculate_compliance_posture()`. Clients cannot directly override `compliance_score` or `cis_status`. |
| **Repudiation** | Operator suppresses a critical finding without an audit trail of when the scan and finding state changed. | Loss of compliance forensic accountability during SOC2 / ISO-27001 audits. | Every `CloudAuditScan` and `MisconfigurationFinding` records immutable UTC `created_at` timestamps, exact `evidence_snippet`, `rule_id`, and `status` in PostgreSQL; Redis caches are invalidated immediately on every mutation. |
| **Information Disclosure** | Sensitive secrets embedded inside uploaded Terraform HCL, IAM policies, or `.eml` payloads leaking into logs or cross-origin responses. | Credential or infrastructure topology exposure. | Raw artifact payloads (`content` / `.eml` bytes) are evaluated in memory and are **not** persisted verbatim in `CloudAuditScan`; only the minimal rule-level `evidence_snippet` and remediation patch are stored. |
| **Denial of Service (DoS)** | **YAML Anchor / Billion-Laughs Deserialization DoS**, arbitrary Python object instantiation (`!!python/object`), deeply nested JSON/HCL brace bombs, or recursive `.eml` MIME bombs. | Exhaustion of backend CPU/memory or remote code execution via unsafe YAML deserialization. | 1. Kubernetes manifests are parsed exclusively with `yaml.safe_load_all()` (disabling arbitrary tag constructors).<br>2. HCL brace extraction (`_extract_brace_block`) runs in linear $O(n)$ single-pass iteration without backtracking regexes.<br>3. `.eml` parsing uses stdlib `email.policy.default` MIME traversal without external network fetches or attachment execution.<br>4. Redis supports configurable rate limiting (`RATE_LIMIT_PER_MINUTE`) and bounded TTL caching. |
| **Elevation of Privilege** | **RBAC & IAM Privilege-Escalation Blind Spots**: Multi-step escalation chains (e.g., `iam:PassRole` + `lambda:CreateFunction` or `ec2:RunInstances`, wildcard `ClusterRole` `verbs: ["*"]`) evading naive single-action checks. | Attacker escalates from developer/CI role to `Account Admin` or Kubernetes `cluster-admin`. | `audit_iam_policy` performs cross-statement graph analysis correlating `iam:PassRole` with serverless/compute execution vectors (`IAM-PRIV-ESC-002`) alongside direct IAM mutation actions (`iam:AttachRolePolicy`, `iam:CreatePolicyVersion`). `audit_kubernetes_yaml` flags wildcard `apiGroups`/`resources`/`verbs` (`CIS-K8S-5.1.3`) across both `Role` and `ClusterRole`. |

## 3. Hardening Recommendations for Production Deployment

1. Enforce `CLOUDGUARD_API_KEY` authentication middleware and mTLS/OIDC SSO behind an ingress reverse proxy before exposing port `8000` beyond localhost/VPC.
2. Restrict CORS `allow_origins` in `backend/app/main.py` from `["*"]` to explicit enterprise console origins.
3. Run PostgreSQL with TLS (`sslmode=require`) and enable Redis `requirepass` + TLS in production environments.
4. Execute `bandit -r backend/app -ll` and `ruff check backend cli` on every pull request via `.github/workflows/cspm-ci.yml`.
