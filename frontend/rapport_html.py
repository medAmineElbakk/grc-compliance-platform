"""Rapport d'audit lisible et imprimable, produit à partir de l'original de la blockchain."""

from __future__ import annotations

from html import escape
from typing import Callable

from textes import TEXTES, probleme, trouve

_STYLE = """body{font-family:'Segoe UI',Arial,sans-serif;color:#14323b;max-width:900px;margin:2rem auto;padding:0 1rem;line-height:1.5}
h1{font-size:1.8rem;margin-bottom:.2rem}h2{font-size:1.2rem;margin-top:2rem}.note{font-size:2.2rem;font-weight:700}
table{border-collapse:collapse;width:100%;font-size:.92rem}th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #c9d8db;vertical-align:top}
th{background:#14323b;color:#fff}tr{break-inside:avoid}code{word-break:break-all;font-size:.85rem}"""


def _table(titres: list[str], lignes: list[list[str]]) -> str:
    tete = "".join(f"<th>{escape(t)}</th>" for t in titres)
    corps = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in ligne) + "</tr>" for ligne in lignes)
    return f"<table><thead><tr>{tete}</tr></thead><tbody>{corps}</tbody></table>"


def _note(valeur: float | None) -> str:
    return "Sans note" if valeur is None else f"{valeur:.1f}".replace(".", ",")


def rapport_html(rapport: dict, etat: dict, quand: Callable[[str], str]) -> str:
    audit, resultats = rapport["audit"], rapport["resultats"]
    demo = audit["summary"].get("demo")
    ordre = ["critical", "high", "medium", "low"]
    ecarts = sorted((r for r in resultats if r["status"] == "NON_COMPLIANT"),
                    key=lambda r: ordre.index(r.get("severity", "low")))
    absents = [r for r in resultats if r["status"] in ("NOT_EVALUATED", "ERROR")]
    noms = {r["asset_id"]: r["asset_name"] for r in resultats if r["asset_id"]}
    signatures = [["Auditeur", f"Signé le {quand(etat['depose_le'])}"]] + [
        [nom, f"Signé le {quand(etat[cle])}" if etat[cle] else "Pas encore signé"]
        for nom, cle in (("Client", "signe_client"), ("RSSI", "signe_rssi"))]
    parties = [
        f"<h1>Rapport de contrôle de sécurité</h1><p>{escape(audit['organization'])}, contrôle n° {audit['id']} "
        f"du {quand(audit['finished_at'])}</p>",
        f"<p><b>Démonstration, réglages simulés : {escape(demo['titre'])}.</b></p>" if demo else "",
        f"<p class='note'>{_note(audit['summary']['overall']['score'])} sur 100</p>"
        f"<p>{len(ecarts)} points à corriger sur {len(resultats)} points examinés, dont {len(absents)} non vérifiés.</p>",
        "<h2>Notes par équipement</h2>",
        _table(["Équipement", "Note sur 100", "À corriger"],
               [[noms.get(i, i), _note(v["score"]), v["counts"]["NON_COMPLIANT"]]
                for i, v in audit["summary"]["by_asset"].items()]),
        "<h2>Points à corriger</h2>",
        _table(["Problème", "Équipement", "Trouvé", "Attendu", "Correction"],
               [[probleme(r), r["asset_name"], trouve(r),
                 TEXTES[r["control_id"]].attendu if r["control_id"] in TEXTES else r["control_title"],
                 r["remediation"] or ""] for r in ecarts]),
        "<h2>Signatures dans la blockchain</h2>", _table(["Partie", "État"], signatures),
        f"<p>Rapport n° {etat['numero']}, empreinte SHA-256 :<br><code>{escape(etat['empreinte'])}</code></p>",
        "<p>Ce fichier est une copie lisible. La preuve est l'original enregistré dans la blockchain. "
        "Ce rapport ne vaut ni certification ISO ni avis juridique.</p>",
    ]
    return (f"<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'><title>Rapport n° {etat['numero']}</title>"
            f"<style>{_STYLE}</style></head><body>{''.join(parties)}</body></html>")
