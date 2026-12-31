"""Mode démonstration : l'établissement fictif évolue à chaque contrôle.

Seules les preuves lues sont changées, en mémoire, selon ``config/demo.yaml``. Le moteur,
les verdicts et la note sont les vrais. Chaque audit garde la mention de son étape.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .connectors import CollectionError, Connector, ConnectorRegistry
from .inventory import Asset


class ScenarioError(Exception):
    pass


class Etape(BaseModel):
    model_config = ConfigDict(extra="forbid")

    titre: str
    changements: dict[str, dict[str, Any]] = Field(default_factory=dict)  # équipement -> chemin -> valeur


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    etapes: list[Etape] = Field(min_length=1)


def load_scenario(path: Path) -> Scenario:
    try:
        return Scenario.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError, ValidationError) as err:
        raise ScenarioError(str(err)) from err


def etape_suivante(scenario: Scenario, dernier_resume: dict[str, Any] | None) -> int:
    """Première étape sans audit précédent. Un ancien audit sans mention compte comme le départ."""
    if dernier_resume is None:
        return 0
    return ((dernier_resume.get("demo") or {}).get("etape", 0) + 1) % len(scenario.etapes)


def mention(scenario: Scenario, etape: int) -> dict[str, Any]:
    return {"etape": etape, "total": len(scenario.etapes), "titre": scenario.etapes[etape].titre}


def _changer(donnees: Any, chemin: str, valeur: Any) -> None:
    *parents, dernier = [int(c) if c.isdigit() else c for c in chemin.split(".")]
    try:
        for cle in parents:
            donnees = donnees[cle]
        donnees[dernier]  # le réglage doit exister : une faute de frappe ne passe pas inaperçue
        donnees[dernier] = valeur
    except (KeyError, IndexError, TypeError) as err:
        raise CollectionError(f"réglage inconnu dans le scénario de démonstration : {chemin}") from err


class _ConnecteurSimule:
    def __init__(self, reel: Connector, changements: dict[str, Any]):
        self.reel, self.changements = reel, changements

    def collect(self, asset: Asset) -> dict[str, Any]:
        donnees = copy.deepcopy(self.reel.collect(asset))
        for chemin, valeur in self.changements.items():
            _changer(donnees, chemin, valeur)
        meta = donnees.get("_meta")
        if isinstance(meta, dict) and meta.get("collector"):
            meta["collector"] += " (réglages simulés)"
        return donnees


class RegistreSimule:
    """Ajoute aux vrais connecteurs les changements des étapes déjà atteintes."""

    def __init__(self, registry: ConnectorRegistry, scenario: Scenario, etape: int):
        self.registry = registry
        self.changements: dict[str, dict[str, Any]] = {}
        for e in scenario.etapes[:etape + 1]:
            for equipement, valeurs in e.changements.items():
                self.changements.setdefault(equipement, {}).update(valeurs)

    def for_asset(self, asset: Asset) -> Connector | _ConnecteurSimule:
        reel = self.registry.for_asset(asset)
        changements = self.changements.get(asset.id)
        return _ConnecteurSimule(reel, changements) if changements else reel
