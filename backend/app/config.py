"""Paramètres de l'application, lus depuis les variables d'environnement."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


@dataclass(frozen=True)
class Settings:
    config_dir: Path
    policies_dir: Path
    database_url: str
    # Jetons d'API par rôle (RBAC). Un rôle sans jeton est désactivé.
    api_tokens: dict[str, str] = field(default_factory=dict)
    connector_timeout: float = 10.0
    log_level: str = "INFO"
    demo: bool = False  # chaque contrôle avance d'une étape du scénario config/demo.yaml
    # Blockchain des rapports ; vide = fonction désactivée.
    chain_rpc: str = ""
    chain_dir: Path = Path("/chain")

    @property
    def inventory_file(self) -> Path:
        return self.config_dir / "inventory.yaml"

    @property
    def demo_file(self) -> Path:
        return self.config_dir / "demo.yaml"

    @property
    def evidence_dir(self) -> Path:
        return self.config_dir / "evidence"

    @property
    def controls_dir(self) -> Path:
        return self.policies_dir / "controls"

    @property
    def frameworks_file(self) -> Path:
        return self.policies_dir / "frameworks.yaml"


def _database_url() -> str:
    explicit = _env("DATABASE_URL")
    if explicit:
        return explicit
    host = _env("DB_HOST")
    if not host:
        # Mode local / tests : base SQLite dans le dossier courant.
        return "sqlite:///./grc_local.db"
    # URL.create échappe les caractères spéciaux (@, :, /, %) des identifiants.
    from sqlalchemy.engine import URL

    url = URL.create(
        "postgresql+psycopg",
        username=_env("DB_USER"),
        password=_env("DB_PASSWORD"),
        host=host,
        port=int(_env("DB_PORT", "5432")),
        database=_env("DB_NAME"),
    )
    return url.render_as_string(hide_password=False)


def load_settings() -> Settings:
    base = Path(__file__).resolve().parent.parent
    tokens = {
        role: _env(f"GRC_{role.upper()}_TOKEN")
        for role in ("admin", "auditor", "viewer")
    }
    tokens |= {role: _env(f"GRC_{role.upper()}_CODE") for role in ("client", "rssi")}
    return Settings(
        config_dir=Path(_env("GRC_CONFIG_DIR", str(base / "config"))),
        policies_dir=Path(_env("GRC_POLICIES_DIR", str(base / "policies"))),
        database_url=_database_url(),
        api_tokens={role: tok for role, tok in tokens.items() if tok},
        connector_timeout=float(_env("GRC_CONNECTOR_TIMEOUT", "10")),
        log_level=_env("GRC_LOG_LEVEL", "INFO").upper(),
        demo=_env("GRC_DEMO") == "1",
        chain_rpc=_env("GRC_CHAIN_RPC"),
        chain_dir=Path(_env("GRC_CHAIN_DIR", "/chain")),
    )


@lru_cache
def get_settings() -> Settings:
    return load_settings()
