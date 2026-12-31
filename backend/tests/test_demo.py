"""Mode démonstration : une étape du scénario par contrôle."""

from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from app.api import create_app
from conftest import auth

# (note, points à corriger) de chaque étape de config/demo.yaml
ATTENDU = [(69.7, 25), (72.8, 23), (75.2, 21), (72.1, 22), (78.3, 19), (84.8, 14)]


@pytest.fixture
def demo(settings):
    with TestClient(create_app(replace(settings, demo=True))) as c:
        yield c


def lancer(client):
    res = client.post("/api/v1/audits", headers=auth("rssi"))
    assert res.status_code == 201, res.text
    return res.json()


def test_each_run_gives_the_next_step_then_starts_again(demo):
    audits = [lancer(demo) for _ in range(len(ATTENDU) + 1)]
    assert [(a["score"], a["counts"]["NON_COMPLIANT"]) for a in audits] == [*ATTENDU, ATTENDU[0]]
    assert [a["demo"]["etape"] for a in audits] == [0, 1, 2, 3, 4, 5, 0]
    assert not any(a["collection_errors"] for a in audits)


def test_fraud_demo_control_never_gets_fixed(demo):
    for _ in ATTENDU:
        numero = lancer(demo)["id"]
        res = demo.get(f"/api/v1/audits/{numero}/results", headers=auth("client"), params={"asset_id": "ad-corp"}).json()
        assert next(r for r in res if r["control_id"] == "IAM-006")["status"] == "NON_COMPLIANT"


def test_simulated_evidence_is_labelled_and_files_stay_unchanged(demo, settings):
    fichier = settings.evidence_dir / "ad-corp.json"
    avant = fichier.read_bytes()
    lancer(demo)
    numero = lancer(demo)["id"]
    res = demo.get(f"/api/v1/audits/{numero}/results", headers=auth("client")).json()
    preuve = {r["asset_id"]: r["evidence"]["collector"] for r in res}
    assert "réglages simulés" in preuve["ad-corp"] and "simulés" not in preuve["srv-dc01"]
    assert fichier.read_bytes() == avant


def test_normal_mode_is_not_simulated(client):
    assert [lancer(client)["score"] for _ in range(2)] == [69.7, 69.7]
    assert client.get("/api/v1/audits/latest", headers=auth("client")).json()["demo"] is None


def test_old_audit_counts_as_the_starting_point(settings):
    with TestClient(create_app(settings)) as c:
        lancer(c)
    with TestClient(create_app(replace(settings, demo=True))) as c:
        assert lancer(c)["demo"]["etape"] == 1


def test_broken_scenario_is_reported(demo, settings):
    settings.demo_file.write_text("etapes: []", encoding="utf-8")
    assert demo.post("/api/v1/audits", headers=auth("rssi")).status_code == 422
