# CloudGuard Policy Accuracy & Latency Benchmark

- **Evaluated:** 2026-12-14 00:36:57 UTC
- **Execution Mode:** `local-engine` (`http://localhost:8000`)
- **Dataset Size:** 32 labeled fixtures (Terraform HCL, Kubernetes YAML, AWS IAM JSON, RFC-5322 `.eml`)

## Summary Metrics

| Engine | Fixtures | Precision | Recall | F1 Score | FPR | Patch Coverage | Mean Latency (ms) | p95 Latency (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `TERRAFORM_HCL` | 10 | 100.00% | 100.00% | 100.00% | 0.00% | 100.0% | 1.46 | 7.31 |
| `KUBERNETES_YAML` | 8 | 100.00% | 100.00% | 100.00% | 0.00% | 100.0% | 1.28 | 1.51 |
| `AWS_IAM_POLICY` | 8 | 100.00% | 100.00% | 100.00% | 0.00% | 100.0% | 0.10 | 0.17 |
| `CLOUD_ALERT_EML` | 6 | 100.00% | 100.00% | 100.00% | 0.00% | 100.0% | 0.38 | 0.56 |
| **OVERALL** | **32** | **100.00%** | **100.00%** | **100.00%** | **0.00%** | **100.0%** | **0.88** | **1.51** |
