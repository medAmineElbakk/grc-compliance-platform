"""Catalogue des contrôles et des référentiels (partie 03)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, field_validator

from .checks import Check
from .inventory import AssetType


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_WEIGHT = {
    Severity.LOW: 1,
    Severity.MEDIUM: 3,
    Severity.HIGH: 5,
    Severity.CRITICAL: 10,
}

_CONTROL_ID = re.compile(r"^[A-Z]{2,5}-[A-Z0-9]{1,6}$")
_check_adapter: TypeAdapter[Check] = TypeAdapter(Check)


class Control(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    objective: str
    applies_to: list[AssetType] = Field(min_length=1)
    when: Check | None = None  # condition sur les attributs de l'actif
    check: Check
    severity: Severity
    remediation: str
    references: dict[str, list[str]] = Field(default_factory=dict)
    enabled: bool = True

    @field_validator("id")
    @classmethod
    def _valid_id(cls, value: str) -> str:
        if not _CONTROL_ID.match(value):
            raise ValueError("format attendu : DOMAINE-NUM (ex. IAM-001)")
        return value


class Framework(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    kind: str = "controls"  # controls | risk_method
    description: str | None = None
    applies_to_data_classes: list[str] = Field(default_factory=list)


class CatalogError(Exception):
    pass


@dataclass
class Catalog:
    controls: list[Control] = field(default_factory=list)
    frameworks: dict[str, Framework] = field(default_factory=dict)

    def get(self, control_id: str) -> Control | None:
        return next((c for c in self.controls if c.id == control_id), None)

    def frameworks_for(self, control: Control, data_classes: list[str],
                       selected: list[str] | None = None) -> list[str]:
        """Référentiels pertinents pour un contrôle sur un actif donné."""
        result = []
        for key in control.references:
            fw = self.frameworks.get(key)
            if fw is None or fw.kind != "controls":
                continue
            if selected and key not in selected:
                continue
            if fw.applies_to_data_classes and not set(fw.applies_to_data_classes) & set(data_classes):
                continue
            result.append(key)
        return result


def _read_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as err:
        raise CatalogError(f"{path.name} : YAML invalide : {err}") from err


def load_catalog(controls_dir: Path, frameworks_file: Path) -> Catalog:
    catalog = Catalog()

    if frameworks_file.exists():
        raw = _read_yaml(frameworks_file) or {}
        for key, value in (raw.get("frameworks") or {}).items():
            try:
                catalog.frameworks[key] = Framework.model_validate(value)
            except ValidationError as err:
                raise CatalogError(f"référentiel {key} : {err}") from err

    if not controls_dir.exists():
        return catalog

    seen: set[str] = set()
    for file in sorted(controls_dir.glob("*.y*ml")):
        raw = _read_yaml(file) or {}
        for index, item in enumerate(raw.get("controls") or []):
            try:
                control = Control.model_validate(item)
            except ValidationError as err:
                ident = item.get("id", f"#{index}") if isinstance(item, dict) else f"#{index}"
                raise CatalogError(f"{file.name} / {ident} : {err}") from err
            if control.id in seen:
                raise CatalogError(f"identifiant de contrôle dupliqué : {control.id}")
            unknown = set(control.references) - set(catalog.frameworks)
            if catalog.frameworks and unknown:
                raise CatalogError(f"{control.id} : référentiel inconnu {sorted(unknown)}")
            seen.add(control.id)
            catalog.controls.append(control)
    return catalog
