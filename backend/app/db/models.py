"""SQLAlchemy async ORM models for CloudGuard CSPM audits and findings."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text, Uuid
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Base declarative class for all CloudGuard ORM models."""


class CloudAuditScan(Base):
    """Represents a cloud infrastructure, Kubernetes, IAM, or alert audit scan."""

    __tablename__ = "cloud_audit_scans"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    scan_code: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
        index=True,
    )
    environment_name: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        index=True,
    )
    artifact_type: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )
    compliance_score: Mapped[float] = mapped_column(
        Float,
        nullable=False,
        default=100.0,
    )
    cis_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="COMPLIANT",
    )
    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    scan_duration_ms: Mapped[float] = mapped_column(
        Float,
        nullable=False,
        default=0.0,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    findings: Mapped[list["MisconfigurationFinding"]] = relationship(
        "MisconfigurationFinding",
        back_populates="scan",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class MisconfigurationFinding(Base):
    """Represents an individual misconfiguration, RBAC drift, or cloud alert finding."""

    __tablename__ = "misconfiguration_findings"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("cloud_audit_scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    framework: Mapped[str] = mapped_column(String(48), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    resource_identifier: Mapped[str] = mapped_column(String(256), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    blast_radius: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_snippet: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_patch: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="OPEN",
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    scan: Mapped[CloudAuditScan] = relationship(
        "CloudAuditScan",
        back_populates="findings",
    )

    __table_args__ = (
        Index("ix_findings_scan_status", "scan_id", "status"),
    )
