"""Modèle de données et accès à la base (partie 06)."""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any, Iterator

from sqlalchemy import (
    JSON, Boolean, Date, DateTime, ForeignKey, Integer, String, Text,
    UniqueConstraint, create_engine,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class AuditRun(Base):
    __tablename__ = "audit_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    triggered_by: Mapped[str] = mapped_column(String(32))
    organization: Mapped[str] = mapped_column(String(200))
    assets_audited: Mapped[int] = mapped_column(Integer)
    controls_in_catalog: Mapped[int] = mapped_column(Integer)
    summary: Mapped[dict[str, Any]] = mapped_column(JSON)
    collection_errors: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)

    results: Mapped[list["ControlResultRow"]] = relationship(
        back_populates="audit", cascade="all, delete-orphan", order_by="ControlResultRow.id")


class ControlResultRow(Base):
    __tablename__ = "control_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    audit_id: Mapped[int] = mapped_column(ForeignKey("audit_runs.id", ondelete="CASCADE"), index=True)
    control_id: Mapped[str] = mapped_column(String(32), index=True)
    control_title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), index=True)
    message: Mapped[str] = mapped_column(Text)
    asset_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    asset_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    asset_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    asset_criticality: Mapped[str | None] = mapped_column(String(16), nullable=True)
    frameworks: Mapped[list[str]] = mapped_column(JSON, default=list)
    references: Mapped[dict[str, list[str]]] = mapped_column(JSON, default=dict)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)

    audit: Mapped[AuditRun] = relationship(back_populates="results")


class ReportAnchor(Base):
    """Lien entre un audit et son rapport enregistré dans la blockchain."""

    __tablename__ = "report_anchors"

    audit_id: Mapped[int] = mapped_column(ForeignKey("audit_runs.id", ondelete="CASCADE"), primary_key=True)
    numero: Mapped[int] = mapped_column(Integer, unique=True)
    empreinte: Mapped[str] = mapped_column(String(66))
    transaction: Mapped[str | None] = mapped_column(String(66), nullable=True)
    bloc: Mapped[int | None] = mapped_column(Integer, nullable=True)


class Risk(Base):
    """Registre des risques : un risque par couple (actif, contrôle)."""

    __tablename__ = "risks"
    __table_args__ = (UniqueConstraint("asset_id", "control_id", name="uq_risk_asset_control"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(64), index=True)
    asset_name: Mapped[str] = mapped_column(String(200))
    control_id: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(16))
    likelihood: Mapped[int] = mapped_column(Integer)
    impact: Mapped[int] = mapped_column(Integer)
    score: Mapped[int] = mapped_column(Integer)
    level: Mapped[str] = mapped_column(String(16), index=True)
    # open | in_treatment | accepted | closed
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    # reduce | accept | avoid | transfer
    treatment: Mapped[str | None] = mapped_column(String(16), nullable=True)
    owner: Mapped[str | None] = mapped_column(String(200), nullable=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)
    manual_assessment: Mapped[bool] = mapped_column(Boolean, default=False)
    first_audit_id: Mapped[int] = mapped_column(Integer)
    last_audit_id: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ActivityLog(Base):
    """Journal des actions effectuées sur la plateforme (traçabilité)."""

    __tablename__ = "activity_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str | None] = mapped_column(String(128), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class Compte(Base):
    """Compte créé par le RSSI. Le mot de passe est haché."""

    __tablename__ = "comptes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    identifiant: Mapped[str] = mapped_column(String(30), unique=True)
    role: Mapped[str] = mapped_column(String(16))  # auditor | client
    mot_de_passe: Mapped[str] = mapped_column(String(200))
    actif: Mapped[bool] = mapped_column(Boolean, default=True)
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Database:
    def __init__(self, url: str):
        kwargs: dict[str, Any] = {"pool_pre_ping": True}
        if url.startswith("sqlite"):
            kwargs = {"connect_args": {"check_same_thread": False}}
        self.engine: Engine = create_engine(url, **kwargs)
        self.session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

    def create_all(self) -> None:
        """Création directe du schéma (SQLite local / tests). En production : Alembic."""
        Base.metadata.create_all(self.engine)

    def session(self) -> Iterator[Session]:
        with self.session_factory() as session:
            yield session
