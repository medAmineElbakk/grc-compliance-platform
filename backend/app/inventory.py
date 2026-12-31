"""Inventaire dynamique des actifs (partie 02).

L'inventaire est un fichier YAML. Il peut être vide ou absent : la plateforme
démarre quand même et tous les contrôles deviennent NOT_APPLICABLE.
Aucun secret n'est stocké dans l'inventaire : seules des références à des
variables d'environnement (``*_env``) sont acceptées.
"""

from __future__ import annotations

import re
from enum import Enum
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator


class AssetType(str, Enum):
    ACTIVE_DIRECTORY = "active_directory"
    FIREWALL = "firewall"
    SIEM = "siem"
    LINUX_SERVER = "linux_server"
    WINDOWS_SERVER = "windows_server"
    CLOUD_ACCOUNT = "cloud_account"
    WEB_APPLICATION = "web_application"
    DATABASE = "database"


class Criticality(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DataClass(str, Enum):
    """Catégories de données traitées, utilisées pour l'applicabilité réglementaire."""

    PERSONAL = "personal"  # loi 09-08
    HEALTH = "health"  # HIPAA
    PAYMENT = "payment"
    INTERNAL = "internal"
    PUBLIC = "public"


class ConnectorType(str, Enum):
    FILE = "file"  # export JSON/YAML produit par un collecteur en lecture seule
    WEB = "web"  # vérification HTTP(S) en direct


def _unsafe_path(value: str) -> bool:
    """Chemin absolu (Unix ou Windows) ou remontée de dossier."""
    posix, win = PurePosixPath(value), PureWindowsPath(value)
    return (
        posix.is_absolute() or win.is_absolute() or bool(win.drive) or bool(win.root)
        or ".." in posix.parts or ".." in win.parts
    )


_SECRET_KEY = re.compile(r"(password|passwd|secret|token|api_?key|private_?key)$", re.I)


class SourceConfig(BaseModel):
    """Comment collecter les preuves d'un actif."""

    model_config = ConfigDict(extra="allow")

    connector: ConnectorType
    path: str | None = None  # pour "file" : chemin relatif à config/evidence
    url: str | None = None  # pour "web"

    @model_validator(mode="after")
    def _check(self) -> "SourceConfig":
        if self.connector is ConnectorType.FILE and not self.path:
            raise ValueError("le connecteur 'file' exige 'path'")
        if self.connector is ConnectorType.WEB:
            if not self.url or not self.url.startswith(("http://", "https://")):
                raise ValueError("le connecteur 'web' exige une 'url' http(s)")
        if self.path and _unsafe_path(self.path):
            raise ValueError("'path' doit être relatif au dossier evidence/")
        for key, value in (self.model_extra or {}).items():
            if _SECRET_KEY.search(key) and not key.endswith("_env"):
                raise ValueError(
                    f"secret '{key}' interdit dans l'inventaire : "
                    f"utiliser '{key}_env' (nom de variable d'environnement)"
                )
            if key.endswith("_env") and not isinstance(value, str):
                raise ValueError(f"'{key}' doit être un nom de variable d'environnement")
        return self


_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,63}$")


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    type: AssetType
    enabled: bool = True
    criticality: Criticality = Criticality.MEDIUM
    owner: str | None = None
    environment: str = "production"
    data_classes: list[DataClass] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    source: SourceConfig

    @field_validator("id")
    @classmethod
    def _valid_id(cls, value: str) -> str:
        if not _ID.match(value):
            raise ValueError("id : minuscules, chiffres, '_', '-', '.' (2 à 64 caractères)")
        return value

    def attributes(self) -> dict[str, Any]:
        """Attributs utilisables dans les conditions d'applicabilité."""
        return {
            "id": self.id,
            "type": self.type.value,
            "criticality": self.criticality.value,
            "environment": self.environment,
            "data_classes": [d.value for d in self.data_classes],
            "tags": list(self.tags),
        }


class Organization(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = "Organisation"
    sector: str | None = None
    country: str | None = None
    # Référentiels retenus par l'organisation ; vide = tous ceux du catalogue.
    frameworks: list[str] = Field(default_factory=list)


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = 1
    organization: Organization = Field(default_factory=Organization)
    assets: list[Asset] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_ids(self) -> "Inventory":
        seen: set[str] = set()
        for asset in self.assets:
            if asset.id in seen:
                raise ValueError(f"identifiant d'actif dupliqué : {asset.id}")
            seen.add(asset.id)
        return self

    @property
    def enabled_assets(self) -> list[Asset]:
        return [a for a in self.assets if a.enabled]

    def get(self, asset_id: str) -> Asset | None:
        return next((a for a in self.assets if a.id == asset_id), None)


class InventoryError(Exception):
    """Inventaire illisible ou invalide (message lisible pour l'utilisateur)."""


def _format_validation(err: ValidationError) -> str:
    lines = []
    for e in err.errors():
        loc = ".".join(str(p) for p in e["loc"])
        lines.append(f"{loc or '<racine>'} : {e['msg']}")
    return "; ".join(lines)


def parse_inventory(data: Any) -> Inventory:
    if data is None:
        return Inventory()
    if not isinstance(data, dict):
        raise InventoryError("l'inventaire doit être un dictionnaire YAML")
    if data.get("assets") is None:
        data = {**data, "assets": []}
    try:
        return Inventory.model_validate(data)
    except ValidationError as err:
        raise InventoryError(_format_validation(err)) from err


def load_inventory(path: Path) -> Inventory:
    """Charge l'inventaire. Fichier absent ou vide => inventaire vide."""
    if not path.exists():
        return Inventory()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as err:
        raise InventoryError(f"YAML invalide : {err}") from err
    return parse_inventory(data)
