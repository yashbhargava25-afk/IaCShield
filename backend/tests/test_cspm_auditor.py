"""Automated pytest suite for CloudGuard CSPM engines, EML parser, and FastAPI routes."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from app.cspm.auditor import (
    audit_artifact,
    calculate_compliance_posture,
    get_preset,
)
from app.db.models import CloudAuditScan, MisconfigurationFinding
from app.db.session import get_db
from app.main import app, cache_client

# ---------------------------------------------------------------------------
# In-memory AsyncSession test double for FastAPI route integration tests
# ---------------------------------------------------------------------------


class _FakeResult:
    def __init__(self, items: list[Any]) -> None:
        self._items = items

    def scalars(self) -> _FakeResult:
        return self

    def all(self) -> list[Any]:
        return list(self._items)

    def scalar_one(self) -> Any:
        if len(self._items) != 1:
            raise AssertionError(f"Expected 1 item, found {len(self._items)}")
        return self._items[0]

    def scalar_one_or_none(self) -> Any | None:
        return self._items[0] if self._items else None


class InMemoryAsyncSession:
    """Minimal async SQLAlchemy session double backed by Python dicts."""

    def __init__(self) -> None:
        self.scans: dict[uuid.UUID, CloudAuditScan] = {}
        self.findings: dict[uuid.UUID, MisconfigurationFinding] = {}

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if isinstance(obj, CloudAuditScan):
            if obj.id is None:
                obj.id = uuid.uuid4()
            if obj.created_at is None:
                obj.created_at = now
            self.scans[obj.id] = obj
            for finding in obj.findings:
                if finding.id is None:
                    finding.id = uuid.uuid4()
                finding.scan_id = obj.id
                if finding.created_at is None:
                    finding.created_at = now
                finding.scan = obj
                self.findings[finding.id] = finding
        elif isinstance(obj, MisconfigurationFinding):
            if obj.id is None:
                obj.id = uuid.uuid4()
            if obj.created_at is None:
                obj.created_at = now
            self.findings[obj.id] = obj

    async def flush(self) -> None:
        return None

    async def commit(self) -> None:
        return None

    async def refresh(self, _obj: Any) -> None:
        return None

    async def execute(self, stmt: Any) -> _FakeResult:
        sql_text = str(stmt)
        if "SELECT 1" in sql_text:
            return _FakeResult([1])

        params = stmt.compile().params
        if "FROM misconfiguration_findings" in sql_text:
            target_id = next(iter(params.values()), None)
            match = [f for f in self.findings.values() if f.id == target_id]
            return _FakeResult(match)

        if "FROM cloud_audit_scans" in sql_text:
            if "WHERE cloud_audit_scans.id" in sql_text:
                target_id = next(iter(params.values()), None)
                match = [s for s in self.scans.values() if s.id == target_id]
                return _FakeResult(match)

            scans = list(self.scans.values())
            if "artifact_type" in params:
                scans = [
                    s for s in scans if s.artifact_type == params["artifact_type_1"]
                ] if "artifact_type_1" in params else [
                    s for s in scans if s.artifact_type in params.values()
                ]
            scans.sort(key=lambda s: s.created_at, reverse=True)
            return _FakeResult(scans)

        return _FakeResult([])


# ---------------------------------------------------------------------------
# Unit tests for CSPM engines
# ---------------------------------------------------------------------------


def test_terraform_detects_public_s3_and_open_ssh_sg() -> None:
    """Verify Terraform HCL engine catches public S3, open SG, unencrypted RDS & IMDSv1."""
    preset = get_preset("aws_public_s3_sg")
    result = audit_artifact(preset["artifact_type"], preset["content"])

    rule_ids = {f.rule_id for f in result.findings}
    assert "CIS-AWS-2.1.5" in rule_ids
    assert "CIS-AWS-5.2" in rule_ids
    assert "CIS-AWS-2.3.1" in rule_ids
    assert "CIS-AWS-5.6" in rule_ids
    assert result.cis_status == "NON_COMPLIANT"
    assert result.compliance_score < 50.0

    s3_finding = next(f for f in result.findings if f.rule_id == "CIS-AWS-2.1.5")
    assert s3_finding.blast_radius == "PUBLIC_INTERNET"
    assert "block_public_acls       = true" in s3_finding.remediation_patch


def test_hardened_terraform_vpc_is_compliant() -> None:
    """Verify hardened Terraform baseline passes with 100.0 COMPLIANT posture."""
    preset = get_preset("hardened_terraform_vpc")
    result = audit_artifact(preset["artifact_type"], preset["content"])

    assert result.findings == []
    assert result.compliance_score == 100.0
    assert result.cis_status == "COMPLIANT"


def test_kubernetes_detects_privileged_and_wildcard_clusterrole() -> None:
    """Verify K8s YAML engine flags privileged container, UID 0, hostNetwork, and ClusterRole '*'."""
    preset = get_preset("k8s_privileged_clusterrole")
    result = audit_artifact(preset["artifact_type"], preset["content"])

    rule_ids = {f.rule_id for f in result.findings}
    assert "CIS-K8S-5.2.1" in rule_ids
    assert "CIS-K8S-5.2.6" in rule_ids
    assert "CIS-K8S-5.2.4" in rule_ids
    assert "CIS-K8S-5.1.3" in rule_ids
    assert result.cis_status == "NON_COMPLIANT"

    rbac_finding = next(f for f in result.findings if f.rule_id == "CIS-K8S-5.1.3")
    assert rbac_finding.blast_radius == "CLUSTER_ADMIN_ESCALATION"
    assert "verbs:" in rbac_finding.remediation_patch


def test_iam_detects_privilege_escalation_and_wildcard_admin() -> None:
    """Verify IAM engine detects PassRole+Lambda escalation, *:* admin, and missing MFA."""
    policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "FullWildcardAdmin",
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*",
                },
                {
                    "Sid": "PassRoleToLambda",
                    "Effect": "Allow",
                    "Action": ["iam:PassRole", "lambda:CreateFunction"],
                    "Resource": "*",
                },
            ],
        }
    )
    result = audit_artifact("AWS_IAM_POLICY", policy)

    rule_ids = {f.rule_id for f in result.findings}
    assert "IAM-PRIV-ESC-001" in rule_ids
    assert "IAM-PRIV-ESC-002" in rule_ids
    assert "CIS-AWS-1.10" in rule_ids
    assert result.critical_count >= 2
    assert result.cis_status == "NON_COMPLIANT"


def test_eml_parser_extracts_guardduty_root_cloudtrail_and_s3_alerts() -> None:
    """Verify RFC-5322 parser extracts IOCs and containment patches from cloud alert EMLs."""
    preset = get_preset("guardduty_root_alert_eml")
    result = audit_artifact(preset["artifact_type"], preset["content"])

    assert result.metadata["aws_account_id"] == "492018475612"
    assert result.metadata["principal_arn"] == "arn:aws:iam::492018475612:root"
    assert result.metadata["source_ip"] == "185.220.101.47"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "GUARDDUTY-ROOT-LOGIN"
    assert finding.blast_radius == "ROOT_ACCOUNT_COMPROMISE"
    assert "aws iam create-virtual-mfa-device" in finding.remediation_patch

    tamper_eml = (
        "From: cloudtrail-alerts@amazonaws.com\n"
        "To: soc@cloudguard.io\n"
        "Subject: CloudTrail StopLogging Alert in 112233445566\n"
        "Content-Type: text/plain; charset=utf-8\n\n"
        "EventName: StopLogging\n"
        "Trail Name: prod-audit-trail\n"
        "Actor: arn:aws:iam::112233445566:user/rogue-admin\n"
        "SourceIP: 203.0.113.99\n"
    )
    tamper_res = audit_artifact("CLOUD_ALERT_EML", tamper_eml)
    assert any(f.rule_id == "CIS-AWS-3.1-TAMPER" for f in tamper_res.findings)
    assert any("aws cloudtrail start-logging --name prod-audit-trail" in f.remediation_patch for f in tamper_res.findings)

    s3_eml = (
        "From: securityhub@amazonaws.com\n"
        "To: secops@cloudguard.io\n"
        "Subject: SecurityHub Alert: S3 PutBucketPolicy Public Exposure\n"
        "Content-Type: text/plain; charset=utf-8\n\n"
        "AWS Account: 998877665544\n"
        "Bucket Name: prod-invoices-archive\n"
        "EventName: PutBucketPolicy\n"
        "Principal: arn:aws:iam::998877665544:user/ci-bot\n"
        "SourceIP: 198.51.100.24\n"
        "Details: S3 bucket policy granted AllUsers public-read access.\n"
    )
    s3_res = audit_artifact("CLOUD_ALERT_EML", s3_eml)
    assert any(f.rule_id == "GUARDDUTY-S3-PUBLIC-EXPOSURE" for f in s3_res.findings)
    assert any(
        "aws s3api put-public-access-block --bucket prod-invoices-archive" in f.remediation_patch
        for f in s3_res.findings
    )


def test_compliance_score_recalculation_helper() -> None:
    """Verify OPEN vs REMEDIATED findings dynamically adjust score and CIS status."""
    preset = get_preset("iam_wildcard_privesc")
    result = audit_artifact(preset["artifact_type"], preset["content"])
    initial_score, initial_status, *_ = calculate_compliance_posture(result.findings)
    assert initial_score < 80.0
    assert initial_status in ("DRIFT_DETECTED", "NON_COMPLIANT")

    for finding in result.findings:
        finding.status = "REMEDIATED"
    new_score, new_status, crit, high, med = calculate_compliance_posture(result.findings)
    assert new_score == 100.0
    assert new_status == "COMPLIANT"
    assert (crit, high, med) == (0, 0, 0)


# ---------------------------------------------------------------------------
# FastAPI endpoint tests with in-memory DB session override
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_api_audit_remediation_and_eml_upload(monkeypatch: pytest.MonkeyPatch) -> None:
    """End-to-end API test for audit preset, EML upload, and finding remediation recalculation."""
    fake_db = InMemoryAsyncSession()

    async def _override_get_db():
        yield fake_db

    async def _noop_async(*_args: Any, **_kwargs: Any) -> None:
        return None

    async def _false_ping() -> bool:
        return False

    monkeypatch.setattr(cache_client, "get_json", _noop_async)
    monkeypatch.setattr(cache_client, "set_json", _noop_async)
    monkeypatch.setattr(cache_client, "invalidate_scan_caches", _noop_async)
    monkeypatch.setattr(cache_client, "ping", _false_ping)

    app.dependency_overrides[get_db] = _override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json()["service"] == "cloudguard-cspm"

            # 1. Run preset Terraform audit
            audit_resp = await client.post(
                "/api/v1/scans/audit",
                json={"preset": "aws_public_s3_sg"},
            )
            assert audit_resp.status_code == 201
            scan_data = audit_resp.json()
            scan_id = scan_data["id"]
            assert scan_data["cis_status"] == "NON_COMPLIANT"
            assert scan_data["compliance_score"] < 50.0
            assert len(scan_data["findings"]) >= 4

            # 2. Remediate every finding via PATCH and verify dynamic posture recalculation
            last_patch: dict[str, Any] = {}
            for finding in scan_data["findings"]:
                patch_resp = await client.patch(
                    f"/api/v1/findings/{finding['id']}",
                    json={"status": "REMEDIATED"},
                )
                assert patch_resp.status_code == 200
                last_patch = patch_resp.json()

            assert last_patch["compliance_score"] == 100.0
            assert last_patch["cis_status"] == "COMPLIANT"
            assert last_patch["critical_count"] == 0

            # 3. Fetch scan detail and confirm persisted recalculated score
            detail_resp = await client.get(f"/api/v1/scans/{scan_id}")
            assert detail_resp.status_code == 200
            assert detail_resp.json()["compliance_score"] == 100.0
            assert detail_resp.json()["cis_status"] == "COMPLIANT"

            # 4. Upload multipart .eml cloud alert
            eml_bytes = get_preset("guardduty_root_alert_eml")["content"].encode("utf-8")
            eml_resp = await client.post(
                "/api/v1/scans/audit-eml",
                files={"file": ("guardduty.eml", eml_bytes, "message/rfc822")},
                data={"environment_name": "aws-org-prod"},
            )
            assert eml_resp.status_code == 201
            eml_data = eml_resp.json()
            assert eml_data["artifact_type"] == "CLOUD_ALERT_EML"
            assert eml_data["alert_metadata"]["aws_account_id"] == "492018475612"
            assert eml_data["findings"][0]["rule_id"] == "GUARDDUTY-ROOT-LOGIN"

            # 5. List scans returns both created scans
            list_resp = await client.get("/api/v1/scans")
            assert list_resp.status_code == 200
            assert len(list_resp.json()) == 2
    finally:
        app.dependency_overrides.clear()
