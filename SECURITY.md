# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Reporting a Vulnerability

If you discover a security issue in CloudGuard (such as a parser bypass, YAML/HCL denial-of-service vector, or RBAC/IAM detection evasion):

1. **Do not** open a public GitHub issue with exploit payloads.
2. Email **security@cloudguard.local** (or use GitHub Private Vulnerability Reporting) with:
   - Affected component (`backend/app/cspm/auditor.py`, `backend/app/main.py`, `frontend/`, or `cli/`)
   - Minimal reproducible payload (redacted HCL/YAML/IAM/EML sample)
   - Expected vs. actual security posture result
3. We acknowledge reports within 48 hours and target remediation patches within 7 days for critical findings.

## Security Controls Built Into CI

Every pull request is verified via `.github/workflows/cspm-ci.yml`:
- **Ruff** linting (`ruff check backend cli`)
- **Bandit** Python SAST (`bandit -r backend/app -ll`)
- **Pytest** regression suite against PostgreSQL 16 and Redis 7
- **TypeScript strict check & Vite build** (`tsc --noEmit && vite build`)
