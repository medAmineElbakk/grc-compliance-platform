"""Rapport d'audit enregistré dans la blockchain, et détection des modifications."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from .blockchain.registre import Registre
from .db import AuditRun, ReportAnchor
from .services import record_activity

_AUDIT = ["id", "organization", "assets_audited", "controls_in_catalog", "summary", "collection_errors"]
_RESULTAT = ["control_id", "control_title", "severity", "status", "asset_id", "asset_name", "asset_type",
             "asset_criticality", "frameworks", "references", "message", "evidence", "remediation"]


def _utc(d: datetime) -> str:
    # SQLite perd le fuseau horaire : les dates de la base sont toujours en UTC.
    d = d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)
    return d.isoformat(timespec="microseconds")


def rapport_de(audit: AuditRun) -> dict[str, Any]:
    """Rapport complet d'un audit. Les responsables et le suivi des risques n'y figurent pas."""
    return {
        "version": 1,
        "audit": {**{c: getattr(audit, c) for c in _AUDIT},
                  "started_at": _utc(audit.started_at), "finished_at": _utc(audit.finished_at)},
        "resultats": sorted(({c: getattr(r, c) for c in _RESULTAT} for r in audit.results),
                            key=lambda r: (r["control_id"], r["asset_id"] or "")),
    }


def certifier(session: Session, registre: Registre, audit: AuditRun, actor: str) -> ReportAnchor:
    ancre = session.get(ReportAnchor, audit.id)
    if ancre is not None:
        return ancre
    session.refresh(audit)  # valeurs exactement telles qu'elles sont en base
    ancre = ReportAnchor(audit_id=audit.id, **registre.deposer(rapport_de(audit)))
    session.add(ancre)
    record_activity(session, actor, "report.certify", f"audit:{audit.id}", {"numero": ancre.numero})
    session.commit()
    return ancre


def comparer(original: dict[str, Any], actuel: dict[str, Any]) -> list[dict[str, Any]]:
    """Liste les champs modifiés entre le rapport original et celui de la base."""
    ecarts = []

    def noter(ou: str, champ: str, avant: Any, apres: Any, regle: str | None = None) -> None:
        if avant != apres:
            ecarts.append({"ou": ou, "champ": champ, "original": avant, "actuel": apres, "regle": regle})

    for champ in sorted(original["audit"].keys() | actuel["audit"].keys()):
        noter("rapport", champ, original["audit"].get(champ), actuel["audit"].get(champ))
    avant, apres = ({(r["control_id"], r["asset_id"]): r for r in x["resultats"]} for x in (original, actuel))
    for cle in sorted(avant.keys() | apres.keys(), key=str):
        a, b = avant.get(cle), apres.get(cle)
        ou = (a or b)["asset_name"] or "rapport"
        if a is None or b is None:
            noter(ou, "resultat", "présent" if a else "absent", "présent" if b else "absent", cle[0])
            continue
        for champ in _RESULTAT:
            noter(ou, champ, a[champ], b[champ], cle[0])
    if not ecarts and len(original["resultats"]) != len(actuel["resultats"]):
        noter("rapport", "nombre de résultats", len(original["resultats"]), len(actuel["resultats"]))
    return ecarts
