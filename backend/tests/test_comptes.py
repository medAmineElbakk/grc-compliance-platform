"""Connexion, et comptes créés par le RSSI."""

import pytest

from app import comptes
from app.db import ActivityLog, Compte
from conftest import TOKENS, auth

MDP = "mot-de-passe-de-test"


def entrer(client, identifiant, mot_de_passe):
    return client.post("/api/v1/connexion", json={"identifiant": identifiant, "mot_de_passe": mot_de_passe})


def session_de(client, identifiant, mot_de_passe):
    return {"X-API-Key": entrer(client, identifiant, mot_de_passe).json()["jeton"]}


def creer(client, identifiant="sara", role="client", mdp=MDP, qui="rssi"):
    return client.post("/api/v1/comptes", headers=auth(qui),
                       json={"identifiant": identifiant, "role": role, "mot_de_passe": mdp})


@pytest.mark.parametrize("identifiant,role", [("auditeur", "auditor"), ("RSSI ", "rssi"), ("client", "client")])
def test_starting_accounts(client, identifiant, role):
    tete = session_de(client, identifiant, TOKENS[role])
    assert client.get("/api/v1/me", headers=tete).json() == {"nom": role, "role": role}


def test_wrong_logins_are_refused(client):
    assert entrer(client, "client", TOKENS["rssi"]).status_code == 401
    assert entrer(client, "admin", TOKENS["admin"]).status_code == 401
    assert entrer(client, "inconnu", "é").status_code == 401


def test_only_the_rssi_manages_accounts(client):
    for qui in ("auditor", "client", "viewer", "admin"):
        assert creer(client, qui=qui).status_code == 403
        assert client.get("/api/v1/comptes", headers=auth(qui)).status_code == 403


def test_rssi_cannot_create_another_rssi(client):
    assert creer(client, role="rssi").status_code == 422
    assert creer(client, role="admin").status_code == 422
    assert creer(client, identifiant="rssi").status_code == 409


def test_account_validation(client):
    assert creer(client, mdp="court").status_code == 422
    assert creer(client, identifiant="Sara B").status_code == 422
    assert creer(client).status_code == 201
    assert creer(client).status_code == 409


def test_created_accounts_have_their_rights(client):
    creer(client, "sara", "client")
    creer(client, "yassine", "auditor")
    lecteur, auditeur = session_de(client, "sara", MDP), session_de(client, "yassine", MDP)
    assert client.post("/api/v1/audits", headers=lecteur).status_code == 403
    assert client.post("/api/v1/audits", headers=auditeur).status_code == 201
    assert client.get("/api/v1/audits/latest", headers=lecteur).json()["triggered_by"] == "yassine"
    assert client.get("/api/v1/comptes", headers=auditeur).status_code == 403


def test_disabled_account_loses_access_at_once(client):
    numero = creer(client).json()["id"]
    tete = session_de(client, "sara", MDP)
    assert client.patch(f"/api/v1/comptes/{numero}", json={"actif": False}, headers=auth("rssi")).status_code == 200
    assert client.get("/api/v1/me", headers=tete).status_code == 401
    assert entrer(client, "sara", MDP).status_code == 401
    client.patch(f"/api/v1/comptes/{numero}", json={"actif": True}, headers=auth("rssi"))
    assert entrer(client, "sara", MDP).status_code == 200


def test_password_is_neither_stored_nor_returned(client):
    assert MDP not in creer(client).text
    assert MDP not in client.get("/api/v1/comptes", headers=auth("rssi")).text
    with client.app.state.db.session_factory() as s:
        assert MDP not in s.query(Compte).one().mot_de_passe
        assert MDP not in str(s.query(ActivityLog).filter_by(action="compte.create").one().details)


def test_forged_or_expired_session_is_refused(client, monkeypatch):
    jeton = entrer(client, "client", TOKENS["client"]).json()["jeton"]
    corps, signature = jeton.split(".")
    for faux in (corps + "." + "0" * 64, "x." + signature, corps + ".", "."):
        assert client.get("/api/v1/me", headers={"X-API-Key": faux}).status_code == 401
    futur = comptes.time.time() + comptes.DUREE_SESSION + 1
    monkeypatch.setattr(comptes.time, "time", lambda: futur)
    assert client.get("/api/v1/me", headers={"X-API-Key": jeton}).status_code == 401


def test_login_is_blocked_after_five_failures(client):
    for _ in range(5):
        assert entrer(client, "client", "faux").status_code == 401
    assert entrer(client, "client", TOKENS["client"]).status_code == 429
    assert entrer(client, "rssi", TOKENS["rssi"]).status_code == 200
