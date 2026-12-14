"""Pydantic v2 request and response schemas for the CloudGuard CSPM API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

ArtifactType = Literal[
    "TERRAFORM_HCL",
    "KUBERNETES_YAML",
    "AWS_IAM_POLICY",
    "CLOUD_ALERT_EML",
]
CisStatus = Literal["COMPLIANT", "DRIFT_DETECTED", "NON_COMPLIANT"]
FindingStatus = Literal["OPEN", "REMEDIATED", "SUPPRESSED"]
PresetName = Literal[
    "aws_public_s3_sg",
    "k8s_privileged_clusterrole",
    "iam_wildcard_privesc",
    "guardduty_root_alert_eml",
    "hardened_terraform_vpc",
]


class FindingOut(BaseModel):
    """Serialized misconfiguration or cloud alert finding."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    rule_id: str
    framework: str
    severity: str
    resource_identifier: str
    title: str
    blast_radius: str
    evidence_snippet: str
    remediation_patch: str
    status: str
    created_at: datetime


class ScanOut(BaseModel):
    """Serialized cloud posture audit scan with associated findings."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_code: str
    environment_name: str
    artifact_type: str
    compliance_score: float
    cis_status: str
    critical_count: int
    high_count: int
    medium_count: int
    scan_duration_ms: float
    created_at: datetime
    findings: list[FindingOut] = Field(default_factory=list)
    alert_metadata: dict[str, Any] | None = None


class AuditRequest(BaseModel):
    """Request payload to audit raw IaC/IAM/EML content or a built-in preset."""

    environment_name: str | None = Field(default=None, max_length=128)
    artifact_type: ArtifactType | None = None
    content: str | None = None
    preset: PresetName | None = None

    @model_validator(mode="after")
    def validate_source(self) -> AuditRequest:
        """Require either a built-in preset or both artifact_type and content."""
        if self.preset is None and (
            self.artifact_type is None or not (self.content and self.content.strip())
        ):
            raise ValueError(
                "Provide either 'preset' or both 'artifact_type' and non-empty 'content'."
            )
        return self


class FindingStatusUpdate(BaseModel):
    """Request payload to update a finding's remediation or suppression state."""

    status: FindingStatus


class FindingPatchOut(BaseModel):
    """Response returned after updating a finding, including recalculated scan posture."""

    finding: FindingOut
    scan_id: uuid.UUID
    scan_code: str
    compliance_score: float
    cis_status: str
    critical_count: int
    high_count: int
    medium_count: int


class HealthOut(BaseModel):
    """Control-plane health status response."""

    status: str
    service: str
    database: str
    redis: str
    compliance_pass_threshold: float
