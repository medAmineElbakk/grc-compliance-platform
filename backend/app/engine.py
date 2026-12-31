"""Moteur de conformité (partie 05).

Sélection des contrôles applicables, collecte isolée par actif, évaluation et
normalisation des résultats. Une erreur de collecte sur un actif produit des
résultats ERROR pour cet actif uniquement ; les autres sont évalués normalement.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .catalog import Catalog, Control
from .checks import evaluate
from .connectors import CollectionError, ConnectorRegistry
from .inventory import Asset, Inventory

log = logging.getLogger("grc.engine")


class Status(str, Enum):
    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_EVALUATED = "NOT_EVALUATED"
    ERROR = "ERROR"


@dataclass
class ControlResult:
    control_id: str
    control_title: str
    severity: str
    status: Status
    message: str
    asset_id: str | None = None
    asset_name: str | None = None
    asset_type: str | None = None
    asset_criticality: str | None = None
    frameworks: list[str] = field(default_factory=list)
    references: dict[str, list[str]] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


@dataclass
class AuditOutcome:
    started_at: datetime
    finished_at: datetime
    results: list[ControlResult]
    collection_errors: dict[str, str]
    assets_audited: int


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ComplianceEngine:
    def __init__(self, catalog: Catalog, registry: ConnectorRegistry):
        self.catalog = catalog
        self.registry = registry

    def _collect(self, asset: Asset) -> dict[str, Any]:
        connector = self.registry.for_asset(asset)
        return connector.collect(asset)

    def _evaluate(self, control: Control, asset: Asset, data: dict[str, Any],
                  selected: list[str]) -> ControlResult:
        base = dict(
            control_id=control.id,
            control_title=control.title,
            severity=control.severity.value,
            asset_id=asset.id,
            asset_name=asset.name,
            asset_type=asset.type.value,
            asset_criticality=asset.criticality.value,
            references=control.references,
        )
        if control.when is not None and evaluate(control.when, asset.attributes()).passed is not True:
            return ControlResult(status=Status.NOT_APPLICABLE,
                                 message="condition d'applicabilité non remplie pour cet actif", **base)

        base["frameworks"] = self.catalog.frameworks_for(
            control, [d.value for d in asset.data_classes], selected)
        outcome = evaluate(control.check, data)
        meta = data.get("_meta") if isinstance(data.get("_meta"), dict) else {}
        evidence = {"observed": outcome.observed}
        if meta.get("collected_at"):
            evidence["collected_at"] = meta["collected_at"]
        if meta.get("collector"):
            evidence["collector"] = meta["collector"]
        message = "; ".join(outcome.details)

        if outcome.passed is True:
            return ControlResult(status=Status.COMPLIANT, message=message, evidence=evidence, **base)
        if outcome.passed is False:
            return ControlResult(status=Status.NON_COMPLIANT, message=message, evidence=evidence,
                                 remediation=control.remediation, **base)
        return ControlResult(status=Status.NOT_EVALUATED, message=message or "preuve insuffisante",
                             evidence=evidence, **base)

    def run(self, inventory: Inventory) -> AuditOutcome:
        started = _utcnow()
        selected = inventory.organization.frameworks
        assets = inventory.enabled_assets
        collected: dict[str, dict[str, Any]] = {}
        errors: dict[str, str] = {}

        needed_types = {t for c in self.catalog.controls if c.enabled for t in c.applies_to}
        for asset in assets:
            if asset.type not in needed_types:
                continue
            try:
                collected[asset.id] = self._collect(asset)
            except CollectionError as err:
                errors[asset.id] = str(err)
                log.warning("collecte échouée pour %s : %s", asset.id, err)
            except Exception as err:  # noqa: BLE001 - isolation volontaire des erreurs
                errors[asset.id] = f"erreur inattendue : {err.__class__.__name__}"
                log.exception("erreur inattendue du connecteur pour %s", asset.id)

        results: list[ControlResult] = []
        for control in self.catalog.controls:
            if not control.enabled:
                continue
            targets = [a for a in assets if a.type in control.applies_to]
            if not targets:
                results.append(ControlResult(
                    control_id=control.id, control_title=control.title,
                    severity=control.severity.value, status=Status.NOT_APPLICABLE,
                    message="aucun actif concerné dans l'inventaire",
                    references=control.references))
                continue
            for asset in targets:
                if asset.id in errors:
                    results.append(ControlResult(
                        control_id=control.id, control_title=control.title,
                        severity=control.severity.value, status=Status.ERROR,
                        message=f"collecte impossible : {errors[asset.id]}",
                        asset_id=asset.id, asset_name=asset.name, asset_type=asset.type.value,
                        asset_criticality=asset.criticality.value,
                        references=control.references))
                    continue
                try:
                    results.append(self._evaluate(control, asset, collected[asset.id], selected))
                except Exception as err:  # noqa: BLE001
                    log.exception("évaluation de %s sur %s impossible", control.id, asset.id)
                    results.append(ControlResult(
                        control_id=control.id, control_title=control.title,
                        severity=control.severity.value, status=Status.ERROR,
                        message=f"erreur d'évaluation : {err.__class__.__name__}",
                        asset_id=asset.id, asset_name=asset.name, asset_type=asset.type.value,
                        asset_criticality=asset.criticality.value,
                        references=control.references))

        return AuditOutcome(started_at=started, finished_at=_utcnow(), results=results,
                            collection_errors=errors, assets_audited=len(assets))
