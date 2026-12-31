"""API REST de la plateforme (orchestration des audits)."""

from __future__ import annotations

import csv
import io
import json
import logging
from dataclasses import asdict
from datetime import date
from typing import Any, Literal

import yaml
from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import __version__
from .blockchain.registre import BlockchainError, Registre
from .certification import certifier, comparer, rapport_de
from .catalog import Catalog, CatalogError, load_catalog
from .comptes import RESERVES, Connexions, TropDEssais, hacher
from .config import Settings, get_settings
from .connectors import ConnectorRegistry, default_registry
from .db import ActivityLog, AuditRun, Compte, ControlResultRow, Database, ReportAnchor, Risk
from .demo import RegistreSimule, ScenarioError, etape_suivante, load_scenario, mention
from .engine import ComplianceEngine
from .inventory import Inventory, InventoryError, load_inventory, parse_inventory
from .security import require_role, require_rssi
from .services import record_activity, run_audit, update_risk

log = logging.getLogger("grc.api")

viewer = require_role("viewer")
auditor = require_role("auditor")
admin = require_role("admin")


# ---------------------------------------------------------------- dépendances

def get_session(request: Request):
    yield from request.app.state.db.session()


def _settings(request: Request) -> Settings:
    return request.app.state.settings


def load_current_inventory(request: Request) -> Inventory:
    try:
        return load_inventory(_settings(request).inventory_file)
    except InventoryError as err:
        raise HTTPException(422, f"inventaire invalide : {err}") from err


def load_current_catalog(request: Request) -> Catalog:
    s = _settings(request)
    try:
        return load_catalog(s.controls_dir, s.frameworks_file)
    except CatalogError as err:
        raise HTTPException(422, f"catalogue invalide : {err}") from err


# -------------------------------------------------------------- sérialisation

def audit_brief(audit: AuditRun) -> dict[str, Any]:
    return {
        "id": audit.id,
        "started_at": audit.started_at.isoformat(),
        "finished_at": audit.finished_at.isoformat(),
        "triggered_by": audit.triggered_by,
        "organization": audit.organization,
        "assets_audited": audit.assets_audited,
        "controls_in_catalog": audit.controls_in_catalog,
        "score": audit.summary["overall"]["score"],
        "coverage": audit.summary["overall"]["coverage"],
        "counts": audit.summary["overall"]["counts"],
        "demo": audit.summary.get("demo"),
    }


RESULT_FIELDS = [
    "control_id", "control_title", "severity", "status", "asset_id", "asset_name",
    "asset_type", "asset_criticality", "frameworks", "references", "message",
    "evidence", "remediation",
]


def result_dict(row: ControlResultRow) -> dict[str, Any]:
    return {f: getattr(row, f) for f in RESULT_FIELDS}


RISK_FIELDS = [
    "id", "asset_id", "asset_name", "control_id", "title", "severity", "likelihood",
    "impact", "score", "level", "status", "treatment", "owner", "due_date", "notes",
    "recommendation", "manual_assessment", "first_audit_id", "last_audit_id",
    "created_at", "updated_at", "closed_at",
]


def risk_dict(risk: Risk) -> dict[str, Any]:
    data = {f: getattr(risk, f) for f in RISK_FIELDS}
    for key in ("due_date", "created_at", "updated_at", "closed_at"):
        if data[key] is not None:
            data[key] = data[key].isoformat()
    return data


class RiskUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "in_treatment", "accepted", "closed"] | None = None
    treatment: Literal["reduce", "accept", "avoid", "transfer"] | None = None
    owner: str | None = Field(default=None, max_length=200)
    due_date: date | None = None
    notes: str | None = Field(default=None, max_length=5000)
    likelihood: int | None = Field(default=None, ge=1, le=5)
    impact: int | None = Field(default=None, ge=1, le=5)


# --------------------------------------------------------------------- routes

router = APIRouter(prefix="/api/v1")


@router.get("/me")
def whoami(request: Request, nom: str = Depends(viewer)) -> dict[str, str]:
    return {"nom": nom, "role": request.state.role}


# ------------------------------------------------------------------- comptes

class Connexion(BaseModel):
    identifiant: str = Field(max_length=100)
    mot_de_passe: str = Field(max_length=200)


class NouveauCompte(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifiant: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{2,29}$")
    mot_de_passe: str = Field(min_length=12, max_length=200)
    role: Literal["auditor", "client"]  # le rôle RSSI ne peut pas être donné


class EtatCompte(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actif: bool


def compte_dict(c: Compte) -> dict[str, Any]:
    return {"id": c.id, "identifiant": c.identifiant, "role": c.role, "actif": c.actif,
            "cree_le": c.cree_le.isoformat()}


@router.post("/connexion")
def connexion(demande: Connexion, request: Request, session: Session = Depends(get_session)):
    try:
        ouverte = request.app.state.connexions.connecter(session, demande.identifiant, demande.mot_de_passe)
    except TropDEssais as err:
        raise HTTPException(429, "trop d'essais, réessayer dans cinq minutes") from err
    if ouverte is None:
        raise HTTPException(401, "identifiant ou mot de passe incorrect")
    return ouverte


@router.get("/comptes")
def list_comptes(_: str = Depends(require_rssi), session: Session = Depends(get_session)):
    return [compte_dict(c) for c in session.scalars(select(Compte).order_by(Compte.identifiant))]


@router.post("/comptes", status_code=201)
def create_compte(demande: NouveauCompte, nom: str = Depends(require_rssi), session: Session = Depends(get_session)):
    compte = Compte(identifiant=demande.identifiant, role=demande.role, mot_de_passe=hacher(demande.mot_de_passe))
    try:
        if demande.identifiant in RESERVES:
            raise HTTPException(409, "cet identifiant existe déjà")
        session.add(compte)
        session.flush()
    except IntegrityError as err:
        raise HTTPException(409, "cet identifiant existe déjà") from err
    record_activity(session, nom, "compte.create", f"compte:{compte.identifiant}", {"role": compte.role})
    session.commit()
    return compte_dict(compte)


@router.patch("/comptes/{compte_id}")
def patch_compte(compte_id: int, demande: EtatCompte, nom: str = Depends(require_rssi),
                 session: Session = Depends(get_session)):
    compte = session.get(Compte, compte_id)
    if compte is None:
        raise HTTPException(404, "compte introuvable")
    compte.actif = demande.actif
    record_activity(session, nom, "compte.update", f"compte:{compte.identifiant}", {"actif": compte.actif})
    session.commit()
    return compte_dict(compte)


@router.get("/inventory")
def get_inventory(_: str = Depends(viewer), inv: Inventory = Depends(load_current_inventory)):
    return {
        "organization": inv.organization.model_dump(),
        "assets": [a.model_dump(mode="json") for a in inv.assets],
        "enabled": len(inv.enabled_assets),
        "total": len(inv.assets),
    }


@router.post("/inventory/validate")
def validate_inventory(content: str = Body(..., media_type="text/plain", max_length=1_000_000),
                       _: str = Depends(auditor)):
    """Valide un inventaire YAML sans l'enregistrer."""
    try:
        inv = parse_inventory(yaml.safe_load(content))
    except yaml.YAMLError as err:
        return {"valid": False, "error": f"YAML invalide : {err}"}
    except InventoryError as err:
        return {"valid": False, "error": str(err)}
    return {"valid": True, "assets": len(inv.assets), "enabled": len(inv.enabled_assets)}


@router.get("/frameworks")
def list_frameworks(_: str = Depends(viewer), cat: Catalog = Depends(load_current_catalog)):
    return {k: v.model_dump() for k, v in cat.frameworks.items()}


@router.get("/controls")
def list_controls(asset_type: str | None = None, framework: str | None = None,
                  _: str = Depends(viewer), cat: Catalog = Depends(load_current_catalog)):
    items = []
    for c in cat.controls:
        if asset_type and asset_type not in [t.value for t in c.applies_to]:
            continue
        if framework and framework not in c.references:
            continue
        items.append(c.model_dump(mode="json", exclude_none=True))
    return items


@router.post("/audits", status_code=201)
def create_audit(request: Request, role: str = Depends(auditor),
                 session: Session = Depends(get_session),
                 inv: Inventory = Depends(load_current_inventory),
                 cat: Catalog = Depends(load_current_catalog)):
    registry, demo = request.app.state.registry, None
    if _settings(request).demo:
        try:
            scenario = load_scenario(_settings(request).demo_file)
        except ScenarioError as err:
            raise HTTPException(422, f"scénario de démonstration invalide : {err}") from err
        dernier = session.scalars(select(AuditRun).order_by(desc(AuditRun.id)).limit(1)).first()
        etape = etape_suivante(scenario, dernier.summary if dernier else None)
        registry, demo = RegistreSimule(registry, scenario, etape), mention(scenario, etape)
    audit, stats = run_audit(session, ComplianceEngine(cat, registry), inv, cat, actor=role, demo=demo)
    certification = {"active": False}
    registre: Registre | None = request.app.state.registre
    if registre is not None:
        # Une panne de la blockchain ne fait pas perdre l'audit : le dépôt pourra être relancé.
        try:
            ancre = certifier(session, registre, audit, role)
            certification = {"active": True, "numero": ancre.numero}
        except BlockchainError as err:
            session.rollback()
            log.warning("rapport de l'audit %s non enregistré : %s", audit.id, err)
            certification = {"active": True, "numero": None, "erreur": str(err)}
    return {**audit_brief(audit), "risks": stats, "collection_errors": audit.collection_errors,
            "certification": certification}


@router.get("/audits")
def list_audits(limit: int = Query(50, ge=1, le=500), _: str = Depends(viewer),
                session: Session = Depends(get_session)):
    rows = session.scalars(select(AuditRun).order_by(desc(AuditRun.id)).limit(limit))
    return [audit_brief(a) for a in rows]


def _get_audit(session: Session, audit_id: int | str) -> AuditRun:
    if audit_id == "latest":
        audit = session.scalars(select(AuditRun).order_by(desc(AuditRun.id)).limit(1)).first()
    else:
        audit = session.get(AuditRun, int(audit_id))
    if audit is None:
        raise HTTPException(404, "audit introuvable")
    return audit


def _audit_key(audit_id: str) -> int | str:
    if audit_id == "latest":
        return audit_id
    if not audit_id.isdigit():
        raise HTTPException(422, "identifiant d'audit invalide")
    return int(audit_id)


@router.get("/audits/{audit_id}")
def get_audit(audit_id: str, _: str = Depends(viewer), session: Session = Depends(get_session)):
    audit = _get_audit(session, _audit_key(audit_id))
    return {**audit_brief(audit), "summary": audit.summary, "collection_errors": audit.collection_errors}


def _filtered_results(audit: AuditRun, status: str | None, asset_id: str | None,
                      framework: str | None, severity: str | None,
                      include_na: bool = True) -> list[ControlResultRow]:
    rows = []
    for r in audit.results:
        if status and r.status != status:
            continue
        if not include_na and r.status == "NOT_APPLICABLE":
            continue
        if asset_id and r.asset_id != asset_id:
            continue
        if framework and framework not in (r.frameworks or []):
            continue
        if severity and r.severity != severity:
            continue
        rows.append(r)
    return rows


@router.get("/audits/{audit_id}/results")
def get_results(audit_id: str, status: str | None = None, asset_id: str | None = None,
                framework: str | None = None, severity: str | None = None,
                _: str = Depends(viewer), session: Session = Depends(get_session)):
    audit = _get_audit(session, _audit_key(audit_id))
    return [result_dict(r) for r in _filtered_results(audit, status, asset_id, framework, severity)]


def _csv_safe(value: Any) -> str:
    """Neutralise l'injection de formules dans les tableurs."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    if text and text[0] in "=+-@\t\r":
        text = "'" + text
    return text


@router.get("/audits/{audit_id}/report")
def export_report(audit_id: str, format: Literal["csv", "json"] = "json",
                  include_not_applicable: bool = False,
                  role: str = Depends(viewer), session: Session = Depends(get_session)):
    audit = _get_audit(session, _audit_key(audit_id))
    rows = _filtered_results(audit, None, None, None, None, include_na=include_not_applicable)
    record_activity(session, role, "report.export", f"audit:{audit.id}", {"format": format})
    session.commit()
    filename = f"grc-audit-{audit.id}.{format}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if format == "json":
        body = {"audit": audit_brief(audit), "summary": audit.summary,
                "collection_errors": audit.collection_errors,
                "results": [result_dict(r) for r in rows]}
        return Response(json.dumps(body, ensure_ascii=False, indent=2, default=str),
                        media_type="application/json", headers=headers)
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow(RESULT_FIELDS)
    for r in rows:
        writer.writerow([_csv_safe(getattr(r, f) if getattr(r, f) is not None else "") for f in RESULT_FIELDS])
    # BOM UTF-8 pour une ouverture correcte dans Excel.
    return Response("﻿" + buffer.getvalue(), media_type="text/csv; charset=utf-8", headers=headers)


# ---------------------------------------------------------------- blockchain

def _registre(request: Request) -> Registre:
    if request.app.state.registre is None:
        raise HTTPException(404, "blockchain non activée")
    return request.app.state.registre


def _lire_chaine(action):
    try:
        return action()
    except BlockchainError as err:
        raise HTTPException(503, str(err)) from err


@router.get("/certification")
def certification_status(request: Request, _: str = Depends(viewer), session: Session = Depends(get_session)):
    """Rapports enregistrés, du plus récent au plus ancien, et état du serveur de l'auditeur."""
    registre: Registre | None = request.app.state.registre
    if registre is None:
        return {"active": False, "rapports": []}
    ancres = list(session.scalars(select(ReportAnchor).order_by(desc(ReportAnchor.numero))))
    try:
        etat = {"bloc": registre.bloc(), "rapports": registre.total()}
        erreur = None
    except BlockchainError as err:
        etat, erreur = None, str(err)
    return {"active": True, "auditeur": etat, "erreur": erreur,
            "rapports": [{"audit_id": a.audit_id, "numero": a.numero, "empreinte": a.empreinte,
                          "transaction": a.transaction, "bloc": a.bloc} for a in ancres]}


@router.post("/audits/{audit_id}/certification", status_code=201)
def certify_audit(audit_id: int, role: str = Depends(auditor), registre: Registre = Depends(_registre),
                  session: Session = Depends(get_session)):
    ancre = _lire_chaine(lambda: certifier(session, registre, _get_audit(session, audit_id), role))
    return {"numero": ancre.numero, "empreinte": ancre.empreinte}


@router.get("/audits/{audit_id}/certification")
def check_certification(audit_id: int, _: str = Depends(viewer), registre: Registre = Depends(_registre),
                        session: Session = Depends(get_session)):
    """Compare le rapport de la base de données avec l'original de la blockchain."""
    audit = _get_audit(session, audit_id)
    ancre = session.get(ReportAnchor, audit_id)
    if ancre is None:
        raise HTTPException(404, "rapport non enregistré dans la blockchain")
    original = _lire_chaine(lambda: registre.rapport(ancre.numero))
    differences = comparer(original, rapport_de(audit))
    return {"etat": asdict(_lire_chaine(lambda: registre.etat(ancre.numero))),
            "identique": not differences, "differences": differences, "original": original}


@router.get("/risks")
def list_risks(status: str | None = None, level: str | None = None, asset_id: str | None = None,
               _: str = Depends(viewer), session: Session = Depends(get_session)):
    query = select(Risk).order_by(desc(Risk.score), Risk.id)
    if status:
        query = query.where(Risk.status == status)
    if level:
        query = query.where(Risk.level == level)
    if asset_id:
        query = query.where(Risk.asset_id == asset_id)
    return [risk_dict(r) for r in session.scalars(query)]


@router.patch("/risks/{risk_id}")
def patch_risk(risk_id: int, payload: RiskUpdate, role: str = Depends(auditor),
               session: Session = Depends(get_session)):
    risk = session.get(Risk, risk_id)
    if risk is None:
        raise HTTPException(404, "risque introuvable")
    changes = payload.model_dump(exclude_unset=True)
    update_risk(risk, changes)
    record_activity(session, role, "risk.update", f"risk:{risk.id}",
                    {k: (v.isoformat() if isinstance(v, date) else v) for k, v in changes.items()})
    session.commit()
    return risk_dict(risk)


@router.get("/activity")
def activity(limit: int = Query(100, ge=1, le=1000), _: str = Depends(admin),
             session: Session = Depends(get_session)):
    rows = session.scalars(select(ActivityLog).order_by(desc(ActivityLog.id)).limit(limit))
    return [{"at": a.at.isoformat(), "actor": a.actor, "action": a.action,
             "target": a.target, "details": a.details} for a in rows]


# ------------------------------------------------------------------ fabrique

def create_app(settings: Settings | None = None, registry: ConnectorRegistry | None = None,
               database: Database | None = None, registre: Registre | None = None) -> FastAPI:
    settings = settings or get_settings()
    logging.basicConfig(level=settings.log_level,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    app = FastAPI(
        title="GRC Platform API",
        description="Automated Governance, Risk and Compliance Platform",
        version=__version__,
    )
    app.state.settings = settings
    app.state.connexions = Connexions(settings.api_tokens)
    app.state.registry = registry or default_registry(settings.evidence_dir, settings.connector_timeout)
    app.state.db = database or Database(settings.database_url)
    if registre is None and settings.chain_rpc:
        registre = Registre("auditeur", settings.chain_rpc, settings.chain_dir / "public/parties.json",
                            settings.chain_dir / "cle/signature.key")
    app.state.registre = registre
    if settings.database_url.startswith("sqlite"):
        app.state.db.create_all()
    if not settings.api_tokens:
        log.warning("Aucun jeton GRC_*_TOKEN défini : les routes /api/v1 répondront 503.")

    @app.get("/")
    def root():
        return {"message": "GRC Platform API", "version": __version__}

    @app.get("/health")
    def health_check():
        return {"service": "grc-backend", "status": "healthy"}

    app.include_router(router)
    return app
