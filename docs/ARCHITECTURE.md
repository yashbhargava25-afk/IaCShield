# CloudGuard Architecture

CloudGuard merges policy-as-code concepts from **Checkov** (Terraform HCL & Kubernetes YAML scanning), **Prowler** (CIS AWS v3 / CIS Kubernetes v1.8 compliance scoring & blast-radius weighting), and **mail-parser** (RFC-5322 MIME cloud alert ingestion) into a unified CSPM control plane.

## System Components

- **Frontend (`frontend/`)**: React 18 + TypeScript + Tailwind CSS + Recharts dark-mode control plane on port `5173`.
- **Control Plane API (`backend/app/main.py`)**: FastAPI async service on port `8000` orchestrating policy evaluation, PostgreSQL persistence, and Redis score caching.
- **Policy Engines (`backend/app/cspm/`)**:
  - `cis_rules.yaml`: Declarative CIS AWS v3, CIS K8s v1.8, NIST 800-53, and AWS Well-Architected weights & blast-radius multipliers.
  - `auditor.py`: Deterministic Terraform HCL evaluator, Kubernetes `yaml.safe_load_all` RBAC/securityContext analyzer, IAM privilege-escalation graph analyzer, and RFC-5322 `.eml` cloud alert parser.
- **Persistence & Cache**: PostgreSQL 16 (`cloud_audit_scans`, `misconfiguration_findings`) and Redis 7.
- **Benchmark CLI (`cli/cloud_bench.py`)**: Evaluates 32 labeled fixtures across all 4 engines for Precision, Recall, F1 Score, FPR, Remediation Patch Coverage, and Mean/p95 Latency.

## Audit & Auto-Remediation Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Engineer as Security / DevSecOps Engineer
    participant UI as React CSPM Console (:5173)
    participant API as FastAPI Control Plane (:8000)
    participant Engine as CSPM Policy Engine (auditor.py)
    participant Redis as Redis 7 Cache
    participant DB as PostgreSQL 16

    Engineer->>UI: Submit Terraform / K8s / IAM / .eml or Preset
    UI->>API: POST /api/v1/scans/audit (or /audit-eml)
    API->>Engine: audit_artifact(artifact_type, content)
    Engine-->>API: Findings + Remediation Patches + CIS Score
    API->>DB: Insert CloudAuditScan & MisconfigurationFindings
    API->>Redis: Invalidate scan list cache
    API-->>UI: 201 Created (ScanOut JSON)
    UI-->>Engineer: Open Side-by-Side Auto-Remediation Drawer

    Engineer->>UI: Click "Mark Remediated" on Finding
    UI->>API: PATCH /api/v1/findings/{finding_id}
    API->>DB: Update finding status & reload scan findings
    API->>Engine: calculate_compliance_posture(findings)
    API->>DB: Persist updated compliance_score & cis_status
    API->>Redis: Invalidate scan & list caches
    API-->>UI: 200 OK (FindingPatchOut)
    UI-->>Engineer: Update compliance score & CIS badge live
```
