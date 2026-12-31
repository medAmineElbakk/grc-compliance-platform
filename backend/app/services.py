"""Services métier : exécution et historisation des audits, registre des risques."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .catalog import Catalog
from .db import ActivityLog, AuditRun, ControlResultRow, Risk, utcnow
from .engine import AuditOutcome, ComplianceEngine, Status
from .inventory import Inventory
from .scoring import estimate_risk, risk_level, summarize

log = logging.getLogger("grc.audit")


def record_activity(session: Session, actor: str, action: str,
                    target: str | None = None, details: dict[str, Any] | None = None) -> None:
    session.add(ActivityLog(actor=actor, action=action, target=target, details=details or {}))
    log.info("action=%s actor=%s target=%s", action, actor, target)


def store_audit(session: Session, outcome: AuditOutcome, inventory: Inventory,
                catalog: Catalog, actor: str, demo: dict[str, Any] | None = None) -> AuditRun:
    audit = AuditRun(
        started_at=outcome.started_at,
        finished_at=outcome.finished_at,
        triggered_by=actor,
        organization=inventory.organization.name,
        assets_audited=outcome.assets_audited,
        controls_in_catalog=len(catalog.controls),
        summary={**summarize(outcome.results), **({"demo": demo} if demo else {})},
        collection_errors=outcome.collection_errors,
    )
    for r in outcome.results:
        audit.results.append(ControlResultRow(
            control_id=r.control_id, control_title=r.control_title, severity=r.severity,
            status=r.status.value, message=r.message, asset_id=r.asset_id,
            asset_name=r.asset_name, asset_type=r.asset_type,
            asset_criticality=r.asset_criticality, frameworks=r.frameworks,
            references=r.references, evidence=r.evidence, remediation=r.remediation,
        ))
    session.add(audit)
    session.flush()
    return audit


def sync_risks(session: Session, audit: AuditRun) -> dict[str, int]:
    """Met à jour le registre à partir des résultats d'un audit.

    - NON_COMPLIANT : crée le risque, ou le rouvre s'il avait été clôturé ;
    - COMPLIANT : clôture automatiquement un risque ouvert ou en traitement ;
    - NOT_EVALUATED / ERROR : aucune modification (absence de preuve).
    Les risques acceptés restent acceptés tant que l'écart persiste.
    """
    stats = {"created": 0, "reopened": 0, "closed": 0, "updated": 0}
    existing = {(r.asset_id, r.control_id): r for r in session.scalars(select(Risk))}
    now = utcnow()

    for row in audit.results:
        if not row.asset_id:
            continue
        key = (row.asset_id, row.control_id)
        risk = existing.get(key)

        if row.status == Status.NON_COMPLIANT.value:
            likelihood, impact, score, level = estimate_risk(row.severity, row.asset_criticality)
            if risk is None:
                risk = Risk(
                    asset_id=row.asset_id, asset_name=row.asset_name or row.asset_id,
                    control_id=row.control_id, title=row.control_title, severity=row.severity,
                    likelihood=likelihood, impact=impact, score=score, level=level,
                    status="open", recommendation=row.remediation,
                    first_audit_id=audit.id, last_audit_id=audit.id,
                )
                session.add(risk)
                existing[key] = risk
                stats["created"] += 1
                continue
            if risk.status == "closed":
                risk.status = "open"
                risk.closed_at = None
                stats["reopened"] += 1
            else:
                stats["updated"] += 1
            if not risk.manual_assessment:
                risk.likelihood, risk.impact, risk.score, risk.level = likelihood, impact, score, level
            risk.title, risk.severity = row.control_title, row.severity
            risk.recommendation = row.remediation
            risk.last_audit_id = audit.id

        elif row.status == Status.COMPLIANT.value and risk is not None:
            if risk.status in ("open", "in_treatment"):
                risk.status = "closed"
                risk.closed_at = now
                risk.notes = ((risk.notes or "") + f"\nClôturé automatiquement (audit #{audit.id} conforme).").strip()
                stats["closed"] += 1
            risk.last_audit_id = audit.id
    session.flush()
    return stats


def run_audit(session: Session, engine: ComplianceEngine, inventory: Inventory,
              catalog: Catalog, actor: str, demo: dict[str, Any] | None = None) -> tuple[AuditRun, dict[str, int]]:
    outcome = engine.run(inventory)
    audit = store_audit(session, outcome, inventory, catalog, actor, demo)
    stats = sync_risks(session, audit)
    record_activity(session, actor, "audit.run", f"audit:{audit.id}", {
        "assets": outcome.assets_audited,
        "score": audit.summary["overall"]["score"],
        "collection_errors": len(outcome.collection_errors),
        "risks": stats,
    })
    session.commit()
    return audit, stats


def update_risk(risk: Risk, changes: dict[str, Any]) -> None:
    """Applique une mise à jour manuelle (traitement, responsable, réévaluation)."""
    for field in ("status", "treatment", "owner", "due_date", "notes"):
        if field in changes:
            setattr(risk, field, changes[field])
    if "likelihood" in changes or "impact" in changes:
        risk.likelihood = changes.get("likelihood", risk.likelihood)
        risk.impact = changes.get("impact", risk.impact)
        risk.score = risk.likelihood * risk.impact
        risk.level = risk_level(risk.score)
        risk.manual_assessment = True
    if changes.get("status") == "closed" and risk.closed_at is None:
        risk.closed_at = utcnow()
    elif changes.get("status") in ("open", "in_treatment", "accepted"):
        risk.closed_at = None
