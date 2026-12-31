"""Indicateurs de conformité et estimation des risques.

Règles :
- les résultats NOT_APPLICABLE sont exclus de tous les indicateurs ;
- le score pondère chaque contrôle par sa gravité et ne compte que les
  contrôles réellement évalués (COMPLIANT / NON_COMPLIANT) ;
- la couverture mesure la part des contrôles applicables effectivement évalués
  (NOT_EVALUATED et ERROR la font baisser, sans être comptés en non-conformité).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable, Mapping

from .catalog import SEVERITY_WEIGHT, Severity

STATUSES = ["COMPLIANT", "NON_COMPLIANT", "NOT_APPLICABLE", "NOT_EVALUATED", "ERROR"]


def _get(row: Any, key: str) -> Any:
    return row[key] if isinstance(row, Mapping) else getattr(row, key)


def _status(row: Any) -> str:
    value = _get(row, "status")
    return getattr(value, "value", value)


def _bucket(rows: list[Any]) -> dict[str, Any]:
    counts = {s: 0 for s in STATUSES}
    ok_w = nc_w = 0
    for row in rows:
        status = _status(row)
        counts[status] += 1
        weight = SEVERITY_WEIGHT[Severity(_get(row, "severity"))]
        if status == "COMPLIANT":
            ok_w += weight
        elif status == "NON_COMPLIANT":
            nc_w += weight
    evaluated = counts["COMPLIANT"] + counts["NON_COMPLIANT"]
    applicable = evaluated + counts["NOT_EVALUATED"] + counts["ERROR"]
    return {
        "counts": counts,
        "score": round(100 * ok_w / (ok_w + nc_w), 1) if ok_w + nc_w else None,
        "coverage": round(100 * evaluated / applicable, 1) if applicable else None,
        "applicable": applicable,
    }


def summarize(results: Iterable[Any]) -> dict[str, Any]:
    rows = list(results)
    by_framework: dict[str, list[Any]] = defaultdict(list)
    by_asset: dict[str, list[Any]] = defaultdict(list)
    by_domain: dict[str, list[Any]] = defaultdict(list)
    by_severity: dict[str, int] = defaultdict(int)

    for row in rows:
        if _status(row) == "NOT_APPLICABLE":
            continue
        for fw in _get(row, "frameworks") or []:
            by_framework[fw].append(row)
        if _get(row, "asset_id"):
            by_asset[_get(row, "asset_id")].append(row)
        by_domain[_get(row, "control_id").split("-")[0]].append(row)
        if _status(row) == "NON_COMPLIANT":
            by_severity[_get(row, "severity")] += 1

    return {
        "overall": _bucket(rows),
        "by_framework": {k: _bucket(v) for k, v in sorted(by_framework.items())},
        "by_asset": {k: _bucket(v) for k, v in sorted(by_asset.items())},
        "by_domain": {k: _bucket(v) for k, v in sorted(by_domain.items())},
        "non_compliant_by_severity": {s.value: by_severity.get(s.value, 0) for s in Severity},
    }


# --- Estimation des risques (méthode qualitative inspirée d'ISO/IEC 27005) ---

LIKELIHOOD_FROM_SEVERITY = {"low": 2, "medium": 3, "high": 4, "critical": 5}
IMPACT_FROM_CRITICALITY = {"low": 2, "medium": 3, "high": 4, "critical": 5}


def risk_level(score: int) -> str:
    if score >= 20:
        return "critical"
    if score >= 12:
        return "high"
    if score >= 6:
        return "medium"
    return "low"


def estimate_risk(severity: str, criticality: str | None) -> tuple[int, int, int, str]:
    """Retourne (vraisemblance, impact, score, niveau) sur une matrice 5x5."""
    likelihood = LIKELIHOOD_FROM_SEVERITY.get(severity, 3)
    impact = IMPACT_FROM_CRITICALITY.get(criticality or "medium", 3)
    score = likelihood * impact
    return likelihood, impact, score, risk_level(score)
