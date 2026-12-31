"""Chaque règle du catalogue doit avoir une traduction en langage simple."""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "frontend"))

from textes import TEXTES, probleme, trouve  # noqa: E402


def catalogue_ids() -> set[str]:
    return {i for f in (ROOT / "policies" / "controls").glob("*.yaml")
            for i in re.findall(r"^  - id: (\S+)", f.read_text(encoding="utf-8"), re.M)}


def resultat(control_id, observed, message="message technique"):
    return {"control_id": control_id, "control_title": "Titre", "message": message,
            "evidence": {"observed": observed}}


def test_every_rule_has_a_plain_text():
    assert set(TEXTES) == catalogue_ids()


def test_found_value_is_readable():
    assert trouve(resultat("IAM-004", {"n": 7})) == "7 administrateurs"
    assert trouve(resultat("CLD-003", {"n": 1})) == "1 utilisateur concerné"
    assert trouve(resultat("IAM-003", {"n": 0})) == "Blocage désactivé"
    assert trouve(resultat("LOG-003", {"s": {"firewall": True, "database": False}})) == "Non surveillé : base de données"


def test_firewall_rule_is_described():
    regles = json.loads((ROOT / "config/evidence/fw-edge.json").read_text(encoding="utf-8"))["rules"]
    assert trouve(resultat("NET-003", {"rules": [regles[1]]})) == "Règle 2 « RDP prestataire (temporaire) », port 3389"


def test_unknown_rule_or_missing_evidence_falls_back():
    assert trouve(resultat("NEW-001", {"x": 1})) == "message technique"
    assert probleme(resultat("NEW-001", {})) == "À corriger : Titre"
    assert trouve(resultat("LOG-003", {"s": None})) == "message technique"
    assert trouve(resultat("IAM-001", {})) == "message technique"


def test_printable_report_escapes_content():
    from rapport_html import rapport_html

    compte = {"counts": {"NON_COMPLIANT": 1}, "score": 15.8}
    rapport = {"audit": {"id": 1, "organization": "<b>Labo</b>", "finished_at": "2026-12-29",
                         "summary": {"overall": compte, "by_asset": {"ad": compte}}},
               "resultats": [{**resultat("IAM-004", {"n": 7}), "status": "NON_COMPLIANT", "asset_id": "ad",
                              "asset_name": "<script>x</script>", "remediation": "Corriger"}]}
    etat = {"numero": 1, "empreinte": "0xab", "depose_le": "d", "signe_client": None, "signe_rssi": None}
    page = rapport_html(rapport, etat, lambda d: d)
    assert "<script>" not in page and "&lt;b&gt;Labo" in page
    assert "7 administrateurs" in page and "15,8" in page and "Pas encore signé" in page
