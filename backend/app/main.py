"""CloudGuard CSPM FastAPI control plane."""

from __future__ import annotations

import json
import logging
import uuid
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    UploadFile,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.cache import RedisCacheClient, build_cache_client
from app.config import get_settings
from app.cspm.auditor import audit_artifact, calculate_compliance_posture, get_preset
from app.db.models import CloudAuditScan, MisconfigurationFinding
from app.db.seed import init_and_seed
from app.db.session import get_db
from app.schemas import (
    AuditRequest,
    FindingOut,
    FindingPatchOut,
    FindingStatusUpdate,
    HealthOut,
    ScanOut,
)

logger = logging.getLogger(__name__)
settings = get_settings()
cache_client: RedisCacheClient = build_cache_client()

DbSession = Annotated[AsyncSession, Depends(get_db)]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database schema/seed data on startup and close Redis on shutdown."""
    try:
        await init_and_seed()
    except (SQLAlchemyError, OSError) as exc:
        logger.warning("Startup DB seed skipped (DB unavailable): %s", exc)
    yield
    await cache_client.close()


app = FastAPI(
    title="CloudGuard CSPM Control Plane",
    version="1.0.0",
    description=(
        "Automated Cloud Security Posture Management (CSPM), IaC Misconfiguration, "
        "Kubernetes RBAC Drift & RFC-5322 Cloud Alert Engine."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _generate_scan_code() -> str:
    return f"CSPM-2026-{uuid.uuid4().hex[:6].upper()}"


async def _persist_audit_result(
    db: AsyncSession,
    environment_name: str,
    artifact_type: str,
    content: str | bytes,
) -> tuple[CloudAuditScan, dict[str, Any] | None]:
    """Run the CSPM audit engine and persist the resulting scan and findings."""
    try:
        result = audit_artifact(
            artifact_type=artifact_type,
            content=content,
            pass_threshold=settings.compliance_pass_threshold,
        )
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid {artifact_type} payload: {exc}",
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Failed to parse {artifact_type} artifact: {exc}",
        ) from exc

    finding_models = [
        MisconfigurationFinding(
            rule_id=item.rule_id,
            framework=item.framework,
            severity=item.severity,
            resource_identifier=item.resource_identifier,
            title=item.title,
            blast_radius=item.blast_radius,
            evidence_snippet=item.evidence_snippet,
            remediation_patch=item.remediation_patch,
            status=item.status,
        )
        for item in result.findings
    ]

    scan = CloudAuditScan(
        scan_code=_generate_scan_code(),
        environment_name=environment_name,
        artifact_type=result.artifact_type,
        compliance_score=result.compliance_score,
        cis_status=result.cis_status,
        critical_count=result.critical_count,
        high_count=result.high_count,
        medium_count=result.medium_count,
        scan_duration_ms=result.scan_duration_ms,
        findings=finding_models,
    )

    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    await cache_client.invalidate_scan_caches(str(scan.id))
    return scan, (result.metadata or None)


@app.get("/health", response_model=HealthOut, tags=["System"])
async def health_check(db: DbSession) -> HealthOut:
    """Verify PostgreSQL and Redis connectivity."""
    db_status = "ok"
    try:
        await db.execute(text("SELECT 1"))
    except (SQLAlchemyError, OSError):
        db_status = "unavailable"

    redis_ok = await cache_client.ping()
    redis_status = "ok" if redis_ok else "unavailable"
    overall = "healthy" if db_status == "ok" and redis_status == "ok" else "degraded"

    return HealthOut(
        status=overall,
        service="cloudguard-cspm",
        database=db_status,
        redis=redis_status,
        compliance_pass_threshold=settings.compliance_pass_threshold,
    )


@app.get("/api/v1/scans", response_model=list[ScanOut], tags=["Scans"])
async def list_scans(
    db: DbSession,
    artifact_type: str | None = Query(default=None),
    cis_status: str | None = Query(default=None),
) -> list[ScanOut]:
    """List cloud posture audit scans ordered from newest to oldest."""
    if artifact_type is None and cis_status is None:
        cached = await cache_client.get_json("cloudguard:scans:list")
        if isinstance(cached, list):
            return [ScanOut.model_validate(item) for item in cached]

    stmt = (
        select(CloudAuditScan)
        .options(selectinload(CloudAuditScan.findings))
        .order_by(CloudAuditScan.created_at.desc())
    )
    if artifact_type:
        stmt = stmt.where(CloudAuditScan.artifact_type == artifact_type)
    if cis_status:
        stmt = stmt.where(CloudAuditScan.cis_status == cis_status)

    result = await db.execute(stmt)
    scans = list(result.scalars().all())
    serialized = [ScanOut.model_validate(scan) for scan in scans]

    if artifact_type is None and cis_status is None:
        await cache_client.set_json(
            "cloudguard:scans:list",
            [item.model_dump(mode="json") for item in serialized],
        )

    return serialized


@app.get("/api/v1/scans/{scan_id}", response_model=ScanOut, tags=["Scans"])
async def get_scan(
    scan_id: uuid.UUID,
    db: DbSession,
) -> ScanOut:
    """Fetch a specific CSPM scan and all its misconfiguration findings."""
    cache_key = f"cloudguard:scan:{scan_id}"
    cached = await cache_client.get_json(cache_key)
    if isinstance(cached, dict):
        return ScanOut.model_validate(cached)

    stmt = (
        select(CloudAuditScan)
        .options(selectinload(CloudAuditScan.findings))
        .where(CloudAuditScan.id == scan_id)
    )
    result = await db.execute(stmt)
    scan = result.scalar_one_or_none()
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )

    serialized = ScanOut.model_validate(scan)
    await cache_client.set_json(cache_key, serialized.model_dump(mode="json"))
    return serialized


@app.post(
    "/api/v1/scans/audit",
    response_model=ScanOut,
    status_code=status.HTTP_201_CREATED,
    tags=["Scans"],
)
async def run_audit_scan(
    payload: AuditRequest,
    db: DbSession,
) -> ScanOut:
    """Audit raw Terraform HCL, Kubernetes YAML, IAM JSON, EML text, or a built-in preset."""
    if payload.preset is not None:
        preset_data = get_preset(payload.preset)
        env_name = payload.environment_name or preset_data["environment_name"]
        artifact_type = preset_data["artifact_type"]
        content: str = preset_data["content"]
    else:
        env_name = payload.environment_name or "custom-cloud-environment"
        artifact_type = payload.artifact_type  # type: ignore[assignment]
        content = payload.content or ""

    scan, alert_meta = await _persist_audit_result(
        db=db,
        environment_name=env_name,
        artifact_type=artifact_type,
        content=content,
    )
    response = ScanOut.model_validate(scan)
    response.alert_metadata = alert_meta
    return response


@app.post(
    "/api/v1/scans/audit-eml",
    response_model=ScanOut,
    status_code=status.HTTP_201_CREATED,
    tags=["Scans"],
)
async def run_eml_alert_audit(
    file: Annotated[UploadFile, File(...)],
    db: DbSession,
    environment_name: Annotated[str, Form()] = "aws-guardduty-alert-ingest",
) -> ScanOut:
    """Ingest and audit a raw RFC-5322 .eml cloud security notification."""
    raw_bytes = await file.read()
    if not raw_bytes or not raw_bytes.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Uploaded .eml file is empty.",
        )

    scan, alert_meta = await _persist_audit_result(
        db=db,
        environment_name=environment_name,
        artifact_type="CLOUD_ALERT_EML",
        content=raw_bytes,
    )
    response = ScanOut.model_validate(scan)
    response.alert_metadata = alert_meta
    return response


@app.patch(
    "/api/v1/findings/{finding_id}",
    response_model=FindingPatchOut,
    tags=["Findings"],
)
async def update_finding_status(
    finding_id: uuid.UUID,
    payload: FindingStatusUpdate,
    db: DbSession,
) -> FindingPatchOut:
    """Update a finding status (OPEN/REMEDIATED/SUPPRESSED) and recalculate scan posture."""
    finding_stmt = select(MisconfigurationFinding).where(
        MisconfigurationFinding.id == finding_id
    )
    finding_result = await db.execute(finding_stmt)
    finding = finding_result.scalar_one_or_none()
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )

    finding.status = payload.status
    await db.flush()

    scan_stmt = (
        select(CloudAuditScan)
        .options(selectinload(CloudAuditScan.findings))
        .where(CloudAuditScan.id == finding.scan_id)
    )
    scan_result = await db.execute(scan_stmt)
    scan = scan_result.scalar_one()

    score, cis_status, crit, high, med = calculate_compliance_posture(
        scan.findings,
        pass_threshold=settings.compliance_pass_threshold,
    )
    scan.compliance_score = score
    scan.cis_status = cis_status
    scan.critical_count = crit
    scan.high_count = high
    scan.medium_count = med

    await db.commit()
    await db.refresh(finding)
    await db.refresh(scan)
    await cache_client.invalidate_scan_caches(str(scan.id))

    return FindingPatchOut(
        finding=FindingOut.model_validate(finding),
        scan_id=scan.id,
        scan_code=scan.scan_code,
        compliance_score=scan.compliance_score,
        cis_status=scan.cis_status,
        critical_count=scan.critical_count,
        high_count=scan.high_count,
        medium_count=scan.medium_count,
    )
