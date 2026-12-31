from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
ROOT = BACKEND.parent
sys.path.insert(0, str(BACKEND))

from app.config import Settings  # noqa: E402

TOKENS = {"admin": "admin-test-token", "auditor": "auditor-test-token", "viewer": "viewer-test-token",
          "client": "client-test-code", "rssi": "rssi-test-code"}


@pytest.fixture
def project_dirs(tmp_path: Path) -> tuple[Path, Path]:
    """Copie de config/ et policies/ du projet, modifiable par chaque test."""
    config = tmp_path / "config"
    policies = tmp_path / "policies"
    shutil.copytree(ROOT / "config", config)
    shutil.copytree(ROOT / "policies", policies)
    return config, policies


@pytest.fixture
def settings(project_dirs, tmp_path: Path) -> Settings:
    config, policies = project_dirs
    return Settings(
        config_dir=config,
        policies_dir=policies,
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        api_tokens=dict(TOKENS),
    )


@pytest.fixture
def client(settings):
    from fastapi.testclient import TestClient

    from app.api import create_app

    with TestClient(create_app(settings)) as c:
        yield c


def auth(role: str) -> dict[str, str]:
    return {"X-API-Key": TOKENS[role]}
