"""Rapports enregistrés dans la blockchain : API, service des parties, contrat."""

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.api import create_app
from app.blockchain.init import genese, preparer
from app.blockchain.partie import create_app as create_partie
from app.blockchain.registre import (
    PARTIES, BlockchainError, Etat, OperationRefusee, Registre, deballer, emballer,
)
from conftest import auth


class RegistreMemoire:
    """Registre en mémoire : mêmes méthodes, sans blockchain."""

    def __init__(self, partie="auditeur", rapports=None):
        self.partie, self.rapports, self.panne = partie, [] if rapports is None else rapports, False

    def _verifier(self):
        if self.panne:
            raise BlockchainError("blockchain injoignable (test)")

    def bloc(self):
        self._verifier()
        return 1

    def total(self):
        return len(self.rapports)

    def etat(self, numero):
        if not 1 <= numero <= len(self.rapports):
            raise OperationRefusee("rapport introuvable dans la blockchain")
        r = self.rapports[numero - 1]
        return Etat(numero, r["empreinte"], "2026-12-29T00:00:00+00:00", r["client"], r["rssi"])

    def rapport(self, numero):
        self._verifier()
        self.etat(numero)
        return deballer(self.rapports[numero - 1]["contenu"])

    def deposer(self, rapport):
        self._verifier()
        empreinte, contenu = emballer(rapport)
        self.rapports.append({"empreinte": empreinte, "contenu": contenu, "client": None, "rssi": None})
        return {"numero": len(self.rapports), "empreinte": empreinte, "transaction": "0x1", "bloc": 1}

    def signer(self, numero, empreinte):
        assert empreinte == self.etat(numero).empreinte
        self.rapports[numero - 1][self.partie] = "2026-12-29T01:00:00+00:00"
        return {"transaction": "0x2", "bloc": 2}


@pytest.fixture
def chaine():
    return RegistreMemoire()


@pytest.fixture
def client(settings, chaine):
    with TestClient(create_app(settings, registre=chaine)) as c:
        yield c


def test_disabled_without_configuration(settings):
    with TestClient(create_app(settings)) as c:
        assert c.post("/api/v1/audits", headers=auth("auditor")).json()["certification"] == {"active": False}
        assert c.get("/api/v1/certification", headers=auth("viewer")).json()["active"] is False
        assert c.get("/api/v1/audits/1/certification", headers=auth("viewer")).status_code == 404


def test_every_audit_report_is_recorded(client, chaine):
    res = client.post("/api/v1/audits", headers=auth("auditor")).json()
    assert res["certification"] == {"active": True, "numero": 1}
    check = client.get(f"/api/v1/audits/{res['id']}/certification", headers=auth("viewer")).json()
    assert check["identique"] and check["differences"] == []
    assert len(check["original"]["resultats"]) == 65
    # Aucun doublon si l'on redemande l'enregistrement.
    assert client.post("/api/v1/audits/1/certification", headers=auth("auditor")).json()["numero"] == 1
    assert len(chaine.rapports) == 1


def test_owner_names_never_leave_the_database(client, chaine):
    client.post("/api/v1/audits", headers=auth("auditor"))
    contenu = json.dumps(chaine.rapport(1), ensure_ascii=False)
    assert "owner" not in contenu and "Équipe IAM" not in contenu


@pytest.mark.parametrize("sql, champ", [
    ("UPDATE control_results SET status='COMPLIANT' WHERE control_id='IAM-006'", "status"),
    ("UPDATE control_results SET message='OK' WHERE control_id='IAM-006'", "message"),
    ("DELETE FROM control_results WHERE control_id='IAM-006'", "resultat"),
    ("UPDATE audit_runs SET organization='Autre'", "organization"),
])
def test_any_change_in_the_database_is_detected(client, sql, champ):
    client.post("/api/v1/audits", headers=auth("auditor"))
    with client.app.state.db.engine.begin() as cnx:
        cnx.execute(text(sql))
    check = client.get("/api/v1/audits/1/certification", headers=auth("viewer")).json()
    assert not check["identique"]
    assert [d["champ"] for d in check["differences"]] == [champ]


def test_audit_survives_blockchain_failure(client, chaine):
    chaine.panne = True
    res = client.post("/api/v1/audits", headers=auth("auditor"))
    assert res.status_code == 201 and res.json()["certification"]["numero"] is None
    assert client.get("/api/v1/certification", headers=auth("viewer")).json()["erreur"]
    assert client.post("/api/v1/audits/1/certification", headers=auth("auditor")).status_code == 503
    chaine.panne = False
    assert client.post("/api/v1/audits/1/certification", headers=auth("auditor")).status_code == 201


def test_viewer_cannot_record(client):
    client.post("/api/v1/audits", headers=auth("auditor"))
    assert client.post("/api/v1/audits/1/certification", headers=auth("viewer")).status_code == 403


def test_party_service_requires_its_code(chaine):
    chaine.deposer({"a": 1})
    client = TestClient(create_partie(RegistreMemoire("client", chaine.rapports), "secret"))
    assert client.get("/rapports/1").status_code == 401
    assert client.post("/rapports/1/signature", headers={"X-Code": "faux"}).status_code == 401
    assert chaine.rapports[0]["client"] is None
    assert client.get("/rapports/1", headers={"X-Code": "secret"}).json() == {"a": 1}
    assert client.post("/rapports/1/signature", headers={"X-Code": "secret"}).status_code == 200
    assert client.get("/rapports/1/etat").json()["signe_client"]
    assert client.get("/rapports/2/etat").status_code == 409
    sans_code = TestClient(create_partie(chaine, ""))
    assert sans_code.get("/rapports/1", headers={"X-Code": ""}).status_code == 401


def test_first_start_creates_separate_keys_once(tmp_path, monkeypatch):
    # Changer de propriétaire demande root : vrai dans le conteneur, pas en CI.
    monkeypatch.setattr("os.chown", lambda *a: None, raising=False)
    hotes = {p: f"10.0.0.{i}" for i, p in enumerate(PARTIES, 1)}
    assert preparer(tmp_path, hotes) is True
    cles = {(tmp_path / p / "signature.key").read_text() for p in PARTIES}
    assert len(cles) == 3
    assert preparer(tmp_path, hotes) is False
    assert cles == {(tmp_path / p / "signature.key").read_text() for p in PARTIES}
    public = "".join(f.read_text() for f in (tmp_path / "public").iterdir())
    assert not any(c.strip().removeprefix("0x") in public for c in cles)


def test_genesis_lists_three_validators():
    validateurs = ["0x" + c * 40 for c in "123"]
    extra = genese(validateurs)["extraData"]
    assert all(v[2:] in extra for v in validateurs)


# --- Contrat réel, sur une blockchain en mémoire (Linux : dépendances de web3[tester])

@pytest.fixture
def parties(tmp_path):
    pytest.importorskip("eth_tester")
    pytest.importorskip("eth")
    from web3 import EthereumTesterProvider, Web3

    w3 = Web3(EthereumTesterProvider())
    comptes = {p: w3.eth.account.create() for p in (*PARTIES, "intrus")}
    for c in comptes.values():
        w3.eth.send_transaction({"from": w3.eth.accounts[0], "to": c.address, "value": 10**20})
    (tmp_path / "parties.json").write_text(json.dumps({"adresses": {p: c.address for p, c in comptes.items()}}))
    for p, c in comptes.items():
        (tmp_path / f"{p}.key").write_text(c.key.hex())
    return {p: Registre(p, "", tmp_path / "parties.json", tmp_path / f"{p}.key", web3=w3, prix=10**10)
            for p in comptes}


def refus(action) -> str:
    """Message de refus. La blockchain de test lève sa propre erreur, avec le code du contrat."""
    from eth_tester.exceptions import TransactionFailed

    from app.blockchain.registre import _SELECTEURS
    with pytest.raises((OperationRefusee, TransactionFailed)) as info:
        action()
    texte = str(info.value)
    return next((m for code, m in _SELECTEURS.items() if repr(bytes.fromhex(code[2:])) in texte or code[2:] in texte), texte)


def test_contract_full_cycle(parties):
    recu = parties["auditeur"].deposer({"note": 69.7, "texte": "é"})
    assert recu["numero"] == 1
    assert parties["auditeur"].deposer({"note": 69.7, "texte": "é"})["numero"] == 1
    assert parties["client"].rapport(1) == {"note": 69.7, "texte": "é"}
    parties["client"].signer(1, recu["empreinte"])
    parties["rssi"].signer(1, recu["empreinte"])
    etat = parties["auditeur"].etat(1)
    assert etat.signe_client and etat.signe_rssi and parties["rssi"].total() == 1


def test_contract_refuses_everything_else(parties):
    recu = parties["auditeur"].deposer({"a": 1})
    for qui, action, message in [
        ("intrus", lambda r: r.deposer({"a": 2}), "pas le droit"),
        ("client", lambda r: r.deposer({"a": 2}), "pas le droit"),
        ("intrus", lambda r: r.signer(1, recu["empreinte"]), "pas le droit"),
        ("auditeur", lambda r: r.signer(1, recu["empreinte"]), "pas le droit"),
        ("client", lambda r: r.signer(1, "0x" + "00" * 32), "empreinte"),
        ("client", lambda r: r.signer(2, recu["empreinte"]), "introuvable"),
    ]:
        assert message in refus(lambda: action(parties[qui]))
    parties["client"].signer(1, recu["empreinte"])
    assert "déjà signé" in refus(lambda: parties["client"].signer(1, recu["empreinte"]))


def test_oversized_report_is_refused(parties):
    import secrets
    with pytest.raises(BlockchainError, match="volumineux"):
        parties["auditeur"].deposer({"x": secrets.token_hex(150_000)})
