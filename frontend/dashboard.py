"""Dashboard de la plateforme GRC, écrit pour un lecteur non spécialiste.

Six pages après la connexion : Accueil (où en est-on ?), À corriger (quoi faire ?), Équipements,
Historique, Rapports certifiés (blockchain), Règles et lois. Les textes simples sont dans ``textes.py``.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import date, datetime, timezone
from html import escape
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import altair as alt
import pandas as pd
import streamlit as st

from api_client import ApiError, GrcApi, partie
from rapport_html import rapport_html
from textes import TEXTES, probleme, trouve

st.set_page_config(page_title="GRC Platform", page_icon=":material/verified_user:", layout="wide")

ENCRE, ENCRE_DOUCE, ACTION, TRAIT = "#14323b", "#4a636b", "#0b6572", "#c9d8db"

ETATS = {  # statut technique -> (classe CSS, signe, texte)
    "COMPLIANT": ("ok", "", "Conforme"),
    "NON_COMPLIANT": ("ko", "✕", "À corriger"),
    "NOT_EVALUATED": ("nv", "?", "Pas vérifié"),
    "ERROR": ("nv", "?", "Pas vérifié"),
}
URGENCES = {
    "Urgent": ("urgent", "Le risque est critique : à traiter en premier."),
    "Important": ("important", "Le risque est élevé : à planifier rapidement."),
    "À prévoir": ("prevoir", "Le risque est moyen ou faible : à corriger ensuite."),
}
URGENCE_DU_NIVEAU = {"critical": "Urgent", "high": "Important", "medium": "À prévoir", "low": "À prévoir"}
NON_VERIFIES = ("NOT_EVALUATED", "ERROR")
GRAVITES = {"critical": "Critique", "high": "Élevée", "medium": "Moyenne", "low": "Faible"}
SUIVIS = {"open": "À faire", "in_treatment": "En cours", "accepted": "Risque accepté",
          "closed": "Corrigé, à confirmer au prochain contrôle"}
TRAITEMENTS = {"": "Non décidé", "reduce": "Réduire (corriger)", "accept": "Accepter",
               "avoid": "Éviter (arrêter l'activité)", "transfer": "Transférer (assurance, prestataire)"}
TYPES = {
    "active_directory": "Annuaire Active Directory", "firewall": "Pare-feu", "siem": "Supervision (SIEM)",
    "linux_server": "Serveur Linux", "windows_server": "Serveur Windows", "database": "Base de données",
    "cloud_account": "Compte cloud", "web_application": "Application web",
}
TEXTES_DE_LOI = {
    "iso27001": "ISO 27001", "nist_csf": "NIST CSF 2.0", "hipaa": "HIPAA",
    "law_09_08": "Loi 09-08", "law_05_20": "Loi 05-20",
}

st.html("""<style>
[data-testid="stHeader"] { background: #14323b; }
[data-testid="stHeader"] * { color: #ffffff; }
[data-testid="stToolbar"]::before { content: "GRC Platform"; font-weight: 700; font-size: 1.1rem; margin: 0 1.25rem 0 .75rem;
  white-space: nowrap; }
[data-testid="stHeaderActionElements"] { display: none; }
[data-testid="stTopNavLink"]:hover { background: #24505c; }
[data-testid="stTopNavLink"][aria-current="page"] { background: #ffffff; }
[data-testid="stTopNavLink"][aria-current="page"] * { color: #14323b; font-weight: 700; }
[data-testid="stMainBlockContainer"] { max-width: 1180px; padding-top: 5rem; padding-bottom: 4rem; }
.st-key-compte { margin-bottom: -1rem; }
h1 { font-size: 2.25rem !important; line-height: 1.2 !important; letter-spacing: -0.01em; }
h2 { font-size: 1.4rem !important; } h3 { font-size: 1.15rem !important; }
.st-key-panneau, [class*="st-key-panneau_"] { background: #fff; border-radius: 12px; padding: 1.25rem 1.5rem; }
[class*="st-key-lien_"] button { justify-content: flex-start; text-align: left; padding: 0; min-height: 0; white-space: normal; }
[class*="st-key-lien_"] button * { white-space: normal !important; overflow: visible !important; }
[class*="st-key-lien_"] button p { color: #14323b; font-weight: 600; font-size: 1.05rem;
  text-decoration: underline; text-decoration-color: #9fb6bb; text-underline-offset: 4px; }
[class*="st-key-lien_"] button:hover p { color: #0b6572; text-decoration-color: #0b6572; }
[class*="st-key-ligne_"] { border-top: 1px solid #c9d8db; padding-top: .7rem; }
.doux { color: #4a636b; } .petit { font-size: .92rem; }
.note b { font-size: 2.6rem; line-height: 1; font-weight: 700; } .faible { color: #b32a22; }
.droite { text-align: right; font-weight: 700; font-size: 1.05rem; }
.cases { display: flex; flex-wrap: wrap; gap: 3px; }
.case { width: 18px; height: 18px; border-radius: 4px; display: inline-flex; align-items: center;
  justify-content: center; font-size: 11px; font-weight: 700; line-height: 1; flex: none; }
.case.ok { background: #bfe3d1; border: 1.5px solid #2f8f63; }
.case.ko { background: #c4322b; color: #fff; }
.case.nv { background: #fce9bd; border: 1.5px solid #805300; color: #805300; }
.legende { display: flex; flex-wrap: wrap; gap: 1.2rem; justify-content: flex-end; }
.legende span.l { display: inline-flex; align-items: center; gap: .45rem; color: #4a636b; font-size: .92rem; }
.badge { display: inline-block; border-radius: 6px; padding: .1rem .6rem; font-weight: 700; font-size: .9rem; }
.badge.urgent { background: #c4322b; color: #fff; } .badge.important { background: #fce9bd; color: #6b4500; }
.badge.prevoir { background: #d8e6e9; color: #14323b; } .badge.suivi { background: #fff; border: 1px solid #c9d8db; }
.constat { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin: .5rem 0 1rem; }
.constat div { border-radius: 10px; padding: 1rem 1.2rem; font-size: 1.15rem; font-weight: 600; }
.constat small { display: block; font-size: .92rem; font-weight: 400; margin-bottom: .25rem; }
.constat .t { background: #fbe6e3; } .constat .a { background: #dff1e8; }
.barre { height: 10px; border-radius: 5px; background: #dfe9eb; } .barre i { display: block; height: 100%;
  border-radius: 5px; background: #0b6572; }
.matrice { border-collapse: separate; border-spacing: 4px; } .matrice td { width: 64px; height: 46px; text-align: center;
  border-radius: 6px; font-weight: 700; } .matrice th { font-weight: 400; color: #4a636b; padding: 0 .5rem; }
@media (max-width: 640px) { .constat { grid-template-columns: 1fr; } .legende { justify-content: flex-start; } }
</style>""")

api = GrcApi(token=st.session_state.get("jeton", ""))


# --- Accès aux données et petits outils --------------------------------------------

def lire(chemin: str, **params):
    try:
        return api.get(chemin, **params)
    except ApiError as err:
        if str(err).startswith("401"):  # session expirée ou compte désactivé
            st.session_state.clear()
            st.session_state["fin_de_session"] = True
            st.rerun()
        st.error(f"La plateforme ne répond pas correctement. Vérifier que le backend est démarré. Détail : {err}")
        st.stop()


def html(texte: str) -> None:
    st.html(texte)


def nombre(valeur: float | None) -> str:
    return "Sans note" if valeur is None else f"{valeur:.1f}".replace(".", ",")


def pluriel(n: int, un: str, plusieurs: str) -> str:
    return f"{n} {un if n < 2 else plusieurs}"


def instant(iso: str) -> datetime:
    d = datetime.fromisoformat(iso)
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    try:
        return d.astimezone(ZoneInfo(st.context.timezone or "UTC"))
    except (ZoneInfoNotFoundError, ValueError):
        return d


def quand(iso: str) -> str:
    return instant(iso).strftime("%d/%m/%Y à %H:%M")


def note_en_grand(valeur: float | None) -> str:
    unite = "" if valeur is None else ' <span class="doux">sur 100</span>'
    return f'<div class="note"><b>{nombre(valeur)}</b>{unite}</div>'


def case(statut: str, titre: str = "") -> str:
    classe, signe, texte = ETATS[statut]
    bulle = escape(f"{titre} : {texte}" if titre else texte, quote=True)
    return f'<span class="case {classe}" role="img" title="{bulle}" aria-label="{bulle}">{signe}</span>'


def cases(resultats: list[dict]) -> str:
    return '<div class="cases">' + "".join(case(r["status"], r["control_title"]) for r in resultats) + "</div>"


def legende(resultats: list[dict]) -> None:
    presents = {ETATS[r["status"]][2] for r in resultats}
    blocs = [f'<span class="l">{case(s)}{ETATS[s][2]}</span>'
             for s in ("COMPLIANT", "NON_COMPLIANT", "NOT_EVALUATED") if ETATS[s][2] in presents]
    html(f'<div class="legende">{"".join(blocs)}</div>')


def badge(urgence: str) -> str:
    return f'<span class="badge {URGENCES[urgence][0]}">{urgence}</span>'


def resultats_de(audit_id) -> list[dict]:
    """Résultats utiles d'un audit : les règles non applicables sont retirées."""
    return [r for r in lire(f"/api/v1/audits/{audit_id}/results") if r["status"] != "NOT_APPLICABLE"]


def risques() -> dict[tuple[str, str], dict]:
    return {(r["asset_id"], r["control_id"]): r for r in lire("/api/v1/risks")}


def problemes(resultats: list[dict], registre: dict) -> list[dict]:
    """Écarts d'un audit, du risque le plus fort au plus faible."""
    liste = []
    for r in resultats:
        if r["status"] == "NON_COMPLIANT":
            risque = registre.get((r["asset_id"], r["control_id"]))
            niveau = risque["level"] if risque else r["severity"]
            liste.append({**r, "risque": risque, "urgence": URGENCE_DU_NIVEAU[niveau],
                          "points": risque["score"] if risque else 0})
    return sorted(liste, key=lambda p: (list(URGENCES).index(p["urgence"]), -p["points"], p["control_id"]))


def ouvrir_probleme(p: dict) -> None:
    st.switch_page(PAGE_CORRIGER, query_params={"regle": p["control_id"], "equipement": p["asset_id"]})


def ligne_probleme(p: dict, prefixe: str, avec_badge: bool = False, avec_equipement: bool = True) -> None:
    with st.container(key=f"ligne_{prefixe}_{p['asset_id']}_{p['control_id']}", gap="xsmall"):
        if avec_badge:
            html(badge(p["urgence"]))
        if avec_badge:
            texte, cote = st.container(), None
        else:
            texte, cote = st.columns([3, 1], vertical_alignment="center")
        with texte:
            if st.button(probleme(p), type="tertiary", key=f"lien_{prefixe}_{p['asset_id']}_{p['control_id']}"):
                ouvrir_probleme(p)
            html(f'<span class="doux petit">{escape(p["asset_name"] if avec_badge and avec_equipement else trouve(p))}</span>')
        if cote:
            with cote:
                etat = p["risque"]["status"] if p["risque"] else "open"
                suivi_visible = f'<br><span class="badge suivi">{SUIVIS[etat]}</span>' if etat != "open" else ""
                html(f'<span class="petit">{escape(p["asset_name"])}</span>{suivi_visible}')


def lancer_controle(libelle: str) -> None:
    if not PEUT_MODIFIER:
        return
    if st.button(libelle, type="primary", key="lancer"):
        with st.spinner("Contrôle en cours : lecture des équipements et comparaison avec les règles…"):
            try:
                res = api.post("/api/v1/audits")
            except ApiError as err:
                st.error(f"Le contrôle n'a pas pu se faire. Détail : {err}")
                return
        st.session_state["message"] = (
            "Contrôle terminé, sans note." if res["score"] is None
            else f"Contrôle terminé. Note : {nombre(res['score'])} sur 100.")
        certification = res.get("certification") or {}
        if certification.get("numero"):
            st.session_state["message"] += " Le rapport est enregistré dans la blockchain."
        elif certification.get("active"):
            st.session_state["message_blockchain"] = (
                "Le rapport n'est pas encore dans la blockchain, car elle ne répond pas. "
                "L'enregistrer plus tard depuis la page Rapports certifiés.")
        st.rerun()


def comparaison(resultats: list[dict]) -> tuple[list[dict], list[dict], list[dict]] | None:
    """Problèmes corrigés, nouveaux, et points devenus invérifiables depuis le contrôle précédent."""
    if len(AUDITS) < 2:
        return None
    avant = {(r["asset_id"], r["control_id"]): r for r in resultats_de(AUDITS[1]["id"])}
    corriges, nouveaux, perdus = [], [], []
    for r in resultats:
        ancien = avant.get((r["asset_id"], r["control_id"]))
        if ancien and ancien["status"] == "NON_COMPLIANT" and r["status"] == "COMPLIANT":
            corriges.append(ancien)
        elif r["status"] == "NON_COMPLIANT" and (not ancien or ancien["status"] != "NON_COMPLIANT"):
            nouveaux.append(r)
        elif ancien and ancien["status"] in ("COMPLIANT", "NON_COMPLIANT") and r["status"] in NON_VERIFIES:
            perdus.append(r)
    return corriges, nouveaux, perdus


def attendre_un_controle() -> None:
    if not AUDITS:
        st.info("Aucun contrôle pour l'instant. Lancer le premier depuis la page Accueil.")
        st.stop()


# --- Accueil -------------------------------------------------------------------------

def premier_lancement() -> None:
    inventaire = lire("/api/v1/inventory")
    equipements = [a for a in inventaire["assets"] if a["enabled"]]
    regles = lire("/api/v1/controls")
    st.title("Vos équipements sont-ils bien protégés ?")
    st.write(f"La plateforme compare {pluriel(len(equipements), 'équipement', 'équipements')} à "
             f"{len(regles)} règles de sécurité, puis indique quoi corriger. Rien n'est modifié sur les équipements.")
    lancer_controle("Lancer le premier contrôle")
    with st.container(key="panneau_depart"):
        st.subheader("Équipements qui seront vérifiés")
        if not equipements:
            st.info("Aucun équipement déclaré. Ajouter un équipement dans config/inventory.yaml.")
        for a in equipements:
            n = sum(a["type"] in c["applies_to"] for c in regles)
            with st.container(key=f"ligne_depart_{a['id']}"):
                html(f'{escape(a["name"])}<span class="doux petit"> : {pluriel(n, "règle", "règles")}</span>')


def accueil() -> None:
    if message := st.session_state.pop("message", None):
        st.success(message)
    if message := st.session_state.pop("message_blockchain", None):
        st.warning(message)
    if not AUDITS:
        premier_lancement()
        return
    audit = lire("/api/v1/audits/latest")
    resultats = resultats_de(audit["id"])
    if not resultats:
        st.title("Aucun équipement à vérifier")
        st.write("Déclarer au moins un équipement dans config/inventory.yaml, puis relancer le contrôle.")
        lancer_controle("Relancer le contrôle")
        return
    liste = problemes(resultats, risques())
    urgents = sum(p["urgence"] == "Urgent" for p in liste)
    conformes = sum(r["status"] == "COMPLIANT" for r in resultats)
    non_verifies = sum(r["status"] in NON_VERIFIES for r in resultats)

    gauche, droite = st.columns([5, 2], gap="large")
    with gauche:
        if liste:
            suite = f", dont {pluriel(urgents, 'urgent', 'urgents')}" if urgents else ""
            st.title(f"{pluriel(len(liste), 'point', 'points')} à corriger{suite}")
        elif non_verifies:
            st.title("Aucun problème trouvé, mais la vérification est incomplète")
        else:
            st.title("Tout est conforme")
        phrase = f"Contrôle du {quand(audit['finished_at'])}. {conformes} des {len(resultats)} points vérifiés sont conformes."
        if non_verifies:
            phrase = (f"Contrôle du {quand(audit['finished_at'])}. {pluriel(conformes, 'point conforme', 'points conformes')}, "
                      f"{pluriel(non_verifies, 'point non vérifié', 'points non vérifiés')} faute d'information.")
        st.write(phrase)
        if demo := audit.get("demo"):
            st.info(f"Mode démonstration, réglages simulés. Étape {demo['etape'] + 1} sur {demo['total']} : "
                    f"**{demo['titre']}**.")
        if (evolution := comparaison(resultats)) is not None:
            corriges, nouveaux, perdus = evolution
            if perdus:
                st.warning(f"{pluriel(len(perdus), 'point n\'est plus vérifié', 'points ne sont plus vérifiés')} depuis le "
                           "contrôle précédent. La note peut changer sans que rien n'ait été corrigé.")
            if corriges or nouveaux:
                st.write(f"Depuis le contrôle précédent : **{pluriel(len(corriges), 'problème corrigé', 'problèmes corrigés')}**, "
                         f"**{pluriel(len(nouveaux), 'nouveau problème', 'nouveaux problèmes')}**.")
            elif not perdus:
                st.write("Aucun changement depuis le contrôle précédent.")
        lancer_controle("Relancer le contrôle")
    with droite:
        html(note_en_grand(audit["score"]) + '<div class="doux petit">Un point grave pèse plus lourd dans la note qu\'un point mineur.</div>')

    for equipement, erreur in audit["collection_errors"].items():
        st.warning(f"L'équipement {equipement} n'a pas pu être lu : {erreur}")

    gauche, droite = st.columns([2, 1], gap="medium")
    with gauche, st.container(key="panneau_etat"):
        t, l = st.columns(2, vertical_alignment="center")
        t.subheader("État des équipements")
        with l:
            legende(resultats)
        lignes_equipements(audit, resultats, "accueil")
    with droite:
        if liste:
            st.subheader("À corriger en premier")
            for p in liste[:3]:
                ligne_probleme(p, "top", avec_badge=True)
            if st.button("Voir tout ce qui est à corriger", type="primary"):
                st.switch_page(PAGE_CORRIGER)


def lignes_equipements(audit: dict, resultats: list[dict], prefixe: str) -> None:
    notes = audit["summary"]["by_asset"]
    ordre = sorted(notes, key=lambda a: (notes[a]["score"] is None, notes[a]["score"] or 0))
    for asset_id in ordre:
        siens = [r for r in resultats if r["asset_id"] == asset_id]
        if not siens:
            continue
        a_corriger = sum(r["status"] == "NON_COMPLIANT" for r in siens)
        note = notes[asset_id]["score"]
        with st.container(key=f"ligne_{prefixe}_{asset_id}"):
            c1, c2, c3, c4 = st.columns([4, 4.2, 2, 1], vertical_alignment="center", gap="small")
            with c1:
                if st.button(siens[0]["asset_name"], type="tertiary", key=f"lien_{prefixe}_{asset_id}"):
                    st.switch_page(PAGE_EQUIPEMENTS, query_params={"equipement": asset_id})
            with c2:
                html(cases(siens))
            with c3:
                muets = sum(r["status"] in NON_VERIFIES for r in siens)
                bilan = [f"{a_corriger} à corriger"] if a_corriger else []
                if muets:
                    bilan.append(f"{muets} non vérifié{'s' if muets > 1 else ''}")
                html(f'<span class="doux petit">{", ".join(bilan) or "Rien à corriger"}</span>')
            with c4:
                faible = " faible" if note is not None and note < 50 else ""
                html(f'<div class="droite{faible}">{nombre(note)}</div>')


# --- À corriger ----------------------------------------------------------------------

def a_corriger() -> None:
    attendre_un_controle()
    audit = AUDITS[0]
    resultats = resultats_de(audit["id"])
    liste = problemes(resultats, risques())
    regle, equipement = st.query_params.get("regle"), st.query_params.get("equipement")
    if regle:
        choisi = next((p for p in liste if p["control_id"] == regle and p["asset_id"] == equipement), None)
        if choisi:
            fiche_probleme(choisi)
        else:
            retour("Revenir à la liste", "retour_liste")
            st.title("Ce problème n'existe plus")
            st.write("Le dernier contrôle indique que ce point est conforme ou qu'il n'a pas été vérifié.")
        return

    st.title(f"{pluriel(len(liste), 'point', 'points')} à corriger" if liste else "Rien à corriger")
    st.write("Cliquer sur un problème pour voir comment le corriger.")
    onglet_liste, onglet_matrice = st.tabs(["Liste des problèmes", "Matrice des risques"])
    with onglet_liste:
        noms = {p["asset_id"]: p["asset_name"] for p in liste}
        c1, _ = st.columns([2, 3])
        choix = c1.selectbox("Équipement", ["", *noms], format_func=lambda i: noms.get(i, "Tous les équipements"))
        visibles = [p for p in liste if not choix or p["asset_id"] == choix]
        for urgence, (_, explication) in URGENCES.items():
            groupe = [p for p in visibles if p["urgence"] == urgence]
            if not groupe:
                continue
            with st.container(key=f"panneau_{URGENCES[urgence][0]}", gap="xsmall"):
                html(f'{badge(urgence)} <b>{pluriel(len(groupe), "problème", "problèmes")}</b> '
                     f'<span class="doux petit">{explication}</span>')
                for p in groupe:
                    ligne_probleme(p, "liste")
        absents = [r for r in resultats if r["status"] in NON_VERIFIES
                   and (not choix or r["asset_id"] == choix)]
        if absents:
            with st.expander(f"{pluriel(len(absents), 'point non vérifié', 'points non vérifiés')}"):
                st.write("L'information nécessaire manque. Ces points ne sont pas comptés comme des fautes.")
                st.dataframe(pd.DataFrame([{"Règle": r["control_title"], "Équipement": r["asset_name"],
                                            "Raison": r["message"]} for r in absents]), hide_index=True)
    with onglet_matrice:
        matrice(liste)


def matrice(liste: list[dict]) -> None:
    st.write("Plus un problème est facile à exploiter et plus l'équipement est important, plus il est urgent.")
    compte = Counter((p["risque"]["likelihood"], p["risque"]["impact"]) for p in liste if p["risque"])
    couleurs = {"critical": ("#c4322b", "#fff"), "high": ("#f3b95f", ENCRE), "medium": ("#fce9bd", ENCRE), "low": ("#d8e6e9", ENCRE)}
    lignes = ""
    for v in range(5, 0, -1):
        lignes += f"<tr><th>{v}</th>"
        for i in range(1, 6):
            s = v * i
            niveau = "critical" if s >= 20 else "high" if s >= 12 else "medium" if s >= 6 else "low"
            fond, encre = couleurs[niveau]
            n = compte.get((v, i), 0)
            lignes += f'<td style="background:{fond};color:{encre};opacity:{1 if n else .35}">{n or ""}</td>'
        lignes += "</tr>"
    pied = "<tr><th></th>" + "".join(f"<th>{i}</th>" for i in range(1, 6)) + "</tr>"
    with st.container(key="panneau_matrice"):
        html('<div class="petit doux">De bas en haut : facilité d\'exploitation (vraisemblance), de 1 à 5.<br>'
             "De gauche à droite : importance de l'équipement (impact), de 1 à 5.</div>"
             f'<table class="matrice" aria-label="Nombre de problèmes par vraisemblance et impact">{lignes}{pied}</table>'
             '<div class="petit doux">Le chiffre indique le nombre de problèmes. Risque = vraisemblance × impact : '
             "critique à partir de 20, élevé à partir de 12, moyen à partir de 6.</div>")


def retour(libelle: str, cle: str) -> None:
    if st.button(libelle, icon=":material/arrow_back:", type="tertiary", key=cle):
        st.query_params.clear()
        st.rerun()


def fiche_probleme(p: dict) -> None:
    texte, risque = TEXTES.get(p["control_id"]), p["risque"]
    regle = next((c for c in lire("/api/v1/controls") if c["id"] == p["control_id"]), {})
    retour("Revenir à la liste", "retour_liste")
    if message := st.session_state.pop("message_suivi", None):
        st.success(message)
    html(f'{badge(p["urgence"])} <span class="doux">{escape(p["asset_name"])}</span>')
    st.title(probleme(p))
    attendu = texte.attendu if texte else p["control_title"]
    html(f'<div class="constat"><div class="t"><small>Trouvé</small>{escape(trouve(p))}</div>'
         f'<div class="a"><small>Attendu</small>{escape(attendu)}</div></div>')

    gauche, droite = st.columns([3, 2], gap="large")
    with gauche:
        st.subheader("Ce qui peut arriver")
        st.write(texte.danger if texte else regle.get("objective", ""))
        st.subheader("Comment corriger")
        st.write(p["remediation"])
        st.write("Après la correction, relancer le contrôle : le problème disparaît tout seul s'il est réglé.")
        st.subheader("Lois et normes concernées")
        references = [f"{TEXTES_DE_LOI.get(k, k)} ({', '.join(v)})" for k, v in (p["references"] or {}).items()
                      if k in p["frameworks"]]
        st.write(", ".join(references) + ". Correspondances indicatives.")
        with st.expander("Détails techniques"):
            st.write(f"Règle {p['control_id']}, gravité {GRAVITES[p['severity']].lower()}.")
            st.code(p["message"], language=None, wrap_lines=True)
            st.json(p["evidence"] or {})
    with droite:
        if risque:
            suivi(risque)


def suivi(risque: dict) -> None:
    with st.container(key="panneau_suivi"):
        st.subheader("Suivi")
        if not PEUT_MODIFIER:
            st.write(f"État : {SUIVIS[risque['status']]}. Responsable : {risque['owner'] or 'non désigné'}.")
            return
        with st.form("suivi", border=False):
            etat = st.selectbox("État", list(SUIVIS), index=list(SUIVIS).index(risque["status"]),
                                format_func=SUIVIS.get)
            responsable = st.text_input("Responsable", risque["owner"] or "", max_chars=200)
            echeance = st.date_input("À corriger avant le", date.fromisoformat(risque["due_date"])
                                     if risque["due_date"] else None, format="DD/MM/YYYY")
            notes = st.text_area("Remarques", risque["notes"] or "", max_chars=5000)
            with st.expander("Évaluation du risque"):
                st.write(f"Risque actuel : {risque['score']} sur 25.")
                traitement = st.selectbox("Décision", list(TRAITEMENTS),
                                          index=list(TRAITEMENTS).index(risque["treatment"] or ""),
                                          format_func=TRAITEMENTS.get)
                vraisemblance = st.slider("Facilité d'exploitation", 1, 5, risque["likelihood"])
                impact = st.slider("Importance de l'équipement", 1, 5, risque["impact"])
            if st.form_submit_button("Enregistrer le suivi", type="primary"):
                donnees = {"status": etat, "treatment": traitement or None, "owner": responsable or None,
                           "notes": notes or None, "due_date": echeance.isoformat() if echeance else None}
                if (vraisemblance, impact) != (risque["likelihood"], risque["impact"]):
                    donnees.update(likelihood=vraisemblance, impact=impact)
                try:
                    api.patch(f"/api/v1/risks/{risque['id']}", donnees)
                except ApiError as err:
                    st.error(f"Le suivi n'a pas été enregistré. Détail : {err}")
                else:
                    st.session_state["message_suivi"] = "Suivi enregistré."
                    st.rerun()


# --- Équipements ---------------------------------------------------------------------

def equipements() -> None:
    attendre_un_controle()
    audit = lire("/api/v1/audits/latest")
    resultats = resultats_de(audit["id"])
    inventaire = {a["id"]: a for a in lire("/api/v1/inventory")["assets"]}
    choisi = st.query_params.get("equipement")
    siens = [r for r in resultats if r["asset_id"] == choisi]
    if siens:
        fiche_equipement(audit, siens, inventaire.get(choisi, {}))
        return

    st.title("Équipements vérifiés")
    st.write("Chaque case est une règle vérifiée. Cliquer sur un équipement pour voir le détail.")
    with st.container(key="panneau_equipements"):
        legende(resultats)
        lignes_equipements(audit, resultats, "equipements")
    inactifs = [a["name"] for a in inventaire.values() if not a["enabled"]]
    if inactifs:
        st.write(f"Déclarés mais non vérifiés, car désactivés : {', '.join(inactifs)}.")


def fiche_equipement(audit: dict, siens: list[dict], fiche: dict) -> None:
    retour("Revenir aux équipements", "retour_equipements")
    asset_id = siens[0]["asset_id"]
    c1, c2 = st.columns([5, 2], gap="large")
    with c1:
        st.title(siens[0]["asset_name"])
        st.write(f"{TYPES.get(siens[0]['asset_type'], '')}. Responsable : {fiche.get('owner') or 'non désigné'}. "
                 f"Importance : {GRAVITES[siens[0]['asset_criticality']].lower()}.")
    with c2:
        html(note_en_grand(audit["summary"]["by_asset"][asset_id]["score"]))
    liste = problemes(siens, risques())
    if liste:
        with st.container(key="panneau_problemes"):
            st.subheader(f"{len(liste)} à corriger")
            for p in liste:
                ligne_probleme(p, "fiche", avec_badge=True, avec_equipement=False)
    for statuts, titre in ((NON_VERIFIES, "Pas vérifiés"), (("COMPLIANT",), "Conformes")):
        groupe = [r for r in siens if r["status"] in statuts]
        if groupe:
            with st.container(key=f"panneau_{statuts[0]}"):
                st.subheader(f"{len(groupe)} {titre.lower() if len(groupe) > 1 else titre.lower().rstrip('s')}")
                for r in groupe:
                    html(f'<div style="display:flex;gap:.6rem;align-items:center">{case(r["status"])}'
                         f'{escape(r["control_title"])}</div>')


# --- Historique ----------------------------------------------------------------------

def historique() -> None:
    attendre_un_controle()
    st.title("Évolution de la note")
    donnees = pd.DataFrame([{"Contrôle": f"N° {a['id']}", "Date": quand(a["finished_at"]), "Note": a["score"],
                             "À corriger": a["counts"]["NON_COMPLIANT"], "Conformes": a["counts"]["COMPLIANT"],
                             "Équipements": a["assets_audited"],
                             **({"Situation simulée": (a.get("demo") or {}).get("titre", "")}
                                if any(x.get("demo") for x in AUDITS) else {})} for a in reversed(AUDITS)])
    if len(donnees) > 1:
        base = alt.Chart(donnees.tail(20)).encode(
            x=alt.X("Contrôle:N", sort=None, title=None, axis=alt.Axis(labelAngle=0, domainColor=TRAIT, ticks=False)),
            y=alt.Y("Note:Q", title="Note sur 100", scale=alt.Scale(domain=[0, 100]),
                    axis=alt.Axis(gridColor="#dfe9eb", domain=False, ticks=False, tickCount=5)),
            tooltip=["Contrôle", "Date", alt.Tooltip("Note:Q", format=".1f"), "À corriger"])
        texte = base.mark_text(dy=-16, fontSize=14, fontWeight=700, color=ENCRE).encode(
            text=alt.Text("Note:Q", format=".1f"))
        with st.container(key="panneau_courbe"):
            st.altair_chart((base.mark_line(color=ACTION, strokeWidth=2)
                             + base.mark_circle(color=ACTION, size=90, opacity=1) + texte)
                            .properties(height=280, background="#ffffff").configure_view(stroke=None)
                            .configure_axis(labelColor=ENCRE_DOUCE, titleColor=ENCRE_DOUCE, labelFontSize=13),
                            width="stretch", theme=None)
        evolution = comparaison(resultats_de(AUDITS[0]["id"]))
        for titre, groupe in zip(("Corrigés depuis le contrôle précédent", "Nouveaux depuis le contrôle précédent", None),
                                 evolution or ()):
            if groupe and titre:
                st.subheader(titre)
                for r in groupe:
                    st.write(f"- {probleme(r)} ({r['asset_name']})")
    else:
        st.write("La courbe apparaîtra après un deuxième contrôle.")

    st.subheader("Tous les contrôles")
    st.dataframe(donnees.iloc[::-1], hide_index=True, width="stretch",
                 column_config={"Note": st.column_config.NumberColumn(format="%.1f")})

    st.subheader("Télécharger un rapport")
    choix = {a["id"]: f"N° {a['id']}, {quand(a['finished_at'])}" for a in AUDITS}
    c1, _ = st.columns([2, 3])
    numero = c1.selectbox("Contrôle", list(choix), format_func=choix.get)
    with st.container(horizontal=True):
        for libelle, fmt, mime in (("Excel (CSV)", "csv", "text/csv"), ("Données (JSON)", "json", "application/json")):
            st.download_button(libelle, lambda f=fmt: api.download(f"/api/v1/audits/{numero}/report", format=f),
                               file_name=f"grc-audit-{numero}.{fmt}", mime=mime, on_click="ignore")


# --- Rapports certifiés (blockchain) ---------------------------------------------------

PARTIES = {"client": "client", "rssi": "RSSI"}
CHAMPS = {"status": "Résultat", "severity": "Gravité", "message": "Constat", "evidence": "Preuve",
          "remediation": "Correction", "summary": "Notes calculées", "resultat": "Présence dans le rapport",
          "finished_at": "Date de fin", "started_at": "Date de début", "organization": "Organisation"}
ETATS_LISIBLES = {"COMPLIANT": "Conforme", "NON_COMPLIANT": "À corriger", "NOT_EVALUATED": "Pas vérifié",
                  "ERROR": "Pas vérifié", "NOT_APPLICABLE": "Non applicable"}


def rapports_certifies() -> None:
    st.title("Rapports certifiés")
    st.write("Chaque rapport de contrôle est enregistré dans une blockchain partagée entre l'auditeur, le client "
             "et le RSSI. Chacun garde sa copie : personne ne peut modifier un rapport sans que cela se voie.")
    attendre_un_controle()
    chaine = lire("/api/v1/certification")
    if not chaine["active"]:
        st.info("La blockchain n'est pas activée sur cette installation.")
        return
    if message := st.session_state.pop("message_signature", None):
        st.success(message)
    if chaine["erreur"]:
        st.warning(f"Le serveur de l'auditeur ne répond pas : {chaine['erreur']}. Réessayer dans une minute.")
    elif chaine["auditeur"]["rapports"] > len(chaine["rapports"]):
        manquants = chaine["auditeur"]["rapports"] - len(chaine["rapports"])
        st.error(f"{pluriel(manquants, 'rapport est présent', 'rapports sont présents')} dans la blockchain "
                 "mais pas dans la base de données. Des données ont peut-être été supprimées.")

    ancres = {r["audit_id"]: r for r in chaine["rapports"]}
    noms = {a["id"]: f"Contrôle N° {a['id']}, {quand(a['finished_at'])}, note {nombre(a['score'])}" for a in AUDITS}
    c1, _ = st.columns([3, 2])
    audit_id = c1.selectbox("Rapport", list(noms), format_func=noms.get)
    ancre = ancres.get(audit_id)
    if ancre is None:
        st.warning("Ce rapport n'est pas encore dans la blockchain.")
        if PEUT_MODIFIER and st.button("Enregistrer ce rapport", type="primary"):
            with st.spinner("Enregistrement dans la blockchain…"):
                try:
                    api.post(f"/api/v1/audits/{audit_id}/certification")
                except ApiError as err:
                    st.error(f"Le rapport n'a pas été enregistré. Détail : {err}")
                    return
            st.session_state["message_signature"] = "Rapport enregistré et signé par l'auditeur."
            st.rerun()
        return

    signatures(ancre)
    verification(audit_id)
    lecture_et_signature(ancre)


def signatures(ancre: dict) -> None:
    """Une carte par partie : signature et copie du rapport."""
    etats = {}
    with st.spinner("Lecture des copies du client et du RSSI…"):
        for cle in PARTIES:
            try:
                etats[cle] = partie(cle).get(f"/rapports/{ancre['numero']}/etat")
            except ApiError:
                etats[cle] = None
    connu = next((e for e in etats.values() if e), None)
    dates = {"auditeur": connu and connu["depose_le"], "client": connu and connu["signe_client"],
             "rssi": connu and connu["signe_rssi"]}
    with st.container(key="panneau_signatures"):
        st.subheader("Signatures")
        for colonne, (cle, nom) in zip(st.columns(3), {"auditeur": "Auditeur", "client": "Client", "rssi": "RSSI"}.items()):
            with colonne:
                if connu is None:
                    etat = "Signature inconnue pour le moment"
                elif dates[cle]:
                    etat = f"Signé le {quand(dates[cle])}"
                else:
                    etat = "Pas encore signé"
                signe = ('<span class="case ok" role="img" aria-label="Signé"></span>' if dates[cle] else
                         '<span class="case nv" role="img" aria-label="Pas encore signé">?</span>')
                copie = ""
                if cle in PARTIES:
                    e = etats[cle]
                    copie = ("Son serveur ne répond pas" if e is None else "Sa copie est identique"
                             if e["empreinte"] == ancre["empreinte"] else "Sa copie est différente")
                html(f'<div style="display:flex;gap:.6rem"><span>{signe}</span><div><b>{nom}</b><br>{etat}'
                     f'<br><span class="doux petit">{copie}</span></div></div>')
        with st.expander("Détails techniques"):
            st.write(f"Rapport n° {ancre['numero']} de la blockchain, bloc {ancre['bloc'] or 'inconnu'}.")
            st.code(f"Empreinte SHA-256 : {ancre['empreinte']}\nTransaction : {ancre['transaction'] or 'inconnue'}",
                    language=None, wrap_lines=True)


def lisible(champ: str, valeur) -> str:
    if champ == "status":
        return ETATS_LISIBLES.get(valeur, str(valeur))
    if champ == "severity":
        return GRAVITES.get(valeur, str(valeur))
    return str(valeur) if len(str(valeur)) <= 200 else str(valeur)[:200] + "…"


def verification(audit_id: int) -> None:
    st.subheader("Le rapport a-t-il été modifié ?")
    st.write("La vérification compare le rapport de l'application avec l'original de la blockchain.")
    if not st.button("Vérifier ce rapport", type="primary"):
        return
    try:
        res = api.get(f"/api/v1/audits/{audit_id}/certification")
    except ApiError as err:
        st.error(f"La vérification n'a pas pu se faire. Détail : {err}")
        return
    if res["identique"]:
        st.success("Rapport authentique : il est identique à l'original de la blockchain.")
        return
    st.error(f"Ce rapport a été modifié : {pluriel(len(res['differences']), 'différence trouvée', 'différences trouvées')} "
             "avec l'original de la blockchain.")
    st.dataframe(pd.DataFrame([{
        "Équipement": d["ou"] if d["regle"] else "Rapport entier",
        "Point": probleme({"control_id": d["regle"], "control_title": d["regle"]}) if d["regle"] else "",
        "Élément modifié": CHAMPS.get(d["champ"], d["champ"]),
        "Original (blockchain)": lisible(d["champ"], d["original"]),
        "Actuel (application)": lisible(d["champ"], d["actuel"]),
    } for d in res["differences"]]), hide_index=True, width="stretch")
    st.write("L'original reste dans la blockchain : le client et le RSSI le lisent en se connectant.")


def bouton_rapport(rapport: dict, etat: dict) -> None:
    st.download_button("Télécharger le rapport", rapport_html(rapport, etat, quand), type="secondary",
                       file_name=f"rapport-certifie-{etat['numero']}.html", mime="text/html", on_click="ignore")


def original_de_l_auditeur(ancre: dict) -> None:
    """Rapport original, lu sur le serveur de l'auditeur."""
    try:
        res = api.get(f"/api/v1/audits/{ancre['audit_id']}/certification")
    except ApiError as err:
        st.error(f"Le rapport original n'a pas pu être lu. Détail : {err}")
        return
    bouton_rapport(res["original"], res["etat"])


def lecture_et_signature(ancre: dict) -> None:
    """Copie de la partie connectée, lue sur son propre serveur, et sa signature."""
    if ROLE not in PARTIES:
        st.subheader("Rapport original")
        original_de_l_auditeur(ancre)
        st.write("Le client et le RSSI signent ce rapport après s'être connectés avec leur propre compte.")
        return
    nom, numero = PARTIES[ROLE], ancre["numero"]
    code = st.session_state.get("code_signature")
    if not code:  # compte créé par le RSSI : la signature du client demande son propre code
        with st.form("ouvrir_copie"):
            code = st.text_input(f"Code de signature du {nom}", type="password")
            st.write("Ce code est remis par le client. Le compte seul ne suffit pas pour signer.")
            if not st.form_submit_button("Ouvrir la copie du rapport"):
                return
    service = partie(ROLE, code)
    try:
        rapport = service.get(f"/rapports/{numero}")
        etat = service.get(f"/rapports/{numero}/etat")
    except ApiError as err:
        st.error(f"Votre copie du rapport n'a pas pu être ouverte. Détail : {err}")
        return
    if not st.session_state.get("code_signature"):
        st.session_state["code_signature"] = code
        st.rerun()
    ecarts = [r for r in rapport["resultats"] if r["status"] == "NON_COMPLIANT"]
    with st.container(key="panneau_copie"):
        st.subheader(f"Copie du {nom}")
        audit = rapport["audit"]
        st.write(f"{audit['organization']}, contrôle du {quand(audit['finished_at'])}. "
                 f"Note : **{nombre(audit['summary']['overall']['score'])} sur 100**. "
                 f"**{pluriel(len(ecarts), 'point', 'points')}** à corriger sur {len(rapport['resultats'])}.")
        with st.expander("Voir les points à corriger"):
            st.dataframe(pd.DataFrame([{"Problème": probleme(r), "Équipement": r["asset_name"], "Trouvé": trouve(r)}
                                       for r in ecarts]), hide_index=True, width="stretch")
        bouton_rapport(rapport, etat)
        if etat[f"signe_{ROLE}"]:
            st.write(f"Vous avez signé ce rapport le {quand(etat[f'signe_{ROLE}'])}.")
            return
        st.write("La signature confirme que vous avez reçu ce rapport. Elle ne peut pas être annulée.")
        if st.button(f"Signer en tant que {nom}", type="primary"):
            with st.spinner("Signature en cours…"):
                try:
                    service.post(f"/rapports/{numero}/signature")
                except ApiError as err:
                    st.error(f"Le rapport n'a pas été signé. Détail : {err}")
                    return
            st.session_state["message_signature"] = f"Rapport signé par le {nom}."
            st.rerun()


# --- Règles et lois ------------------------------------------------------------------

def regles_et_lois() -> None:
    controles = lire("/api/v1/controls")
    referentiels = lire("/api/v1/frameworks")
    st.title("Règles et lois")
    st.write(f"La plateforme vérifie {len(controles)} règles. Chacune est reliée aux lois et aux normes qui la justifient.")
    if AUDITS:
        notes = lire("/api/v1/audits/latest")["summary"]["by_framework"]
        with st.container(key="panneau_lois"):
            st.subheader("Note par loi et par norme")
            for cle, v in sorted(notes.items(), key=lambda kv: (kv[1]["score"] is None, kv[1]["score"] or 0)):
                with st.container(key=f"ligne_loi_{cle}"):
                    c1, c2, c3 = st.columns([5, 4, 1.2], vertical_alignment="center")
                    with c1:
                        html(f'{escape(referentiels.get(cle, {}).get("name", cle))}<br>'
                             f'<span class="doux petit">{pluriel(v["applicable"], "point vérifié", "points vérifiés")}</span>')
                    with c2:
                        html(f'<div class="barre"><i style="width:{v["score"] or 0}%"></i></div>')
                    with c3:
                        html(f'<div class="droite">{nombre(v["score"])}</div>')
        st.caption("Ces correspondances aident à l'analyse. Elles ne valent ni certification ni avis juridique.")

    st.subheader("Liste des règles")
    c1, c2 = st.columns(2)
    genre = c1.selectbox("Type d'équipement", ["", *TYPES], format_func=lambda t: TYPES.get(t, "Tous les types"))
    loi = c2.selectbox("Loi ou norme", ["", *TEXTES_DE_LOI], format_func=lambda f: TEXTES_DE_LOI.get(f, "Toutes"))
    visibles = [c for c in controles if (not genre or genre in c["applies_to"]) and (not loi or loi in c["references"])]
    st.write(pluriel(len(visibles), "règle", "règles"))
    st.dataframe(pd.DataFrame([{
        "Code": c["id"], "Règle": c["title"],
        "Attendu": TEXTES[c["id"]].attendu if c["id"] in TEXTES else c["objective"],
        "Équipement": ", ".join(TYPES.get(t, t) for t in c["applies_to"]), "Gravité": GRAVITES[c["severity"]],
        "Lois et normes": ", ".join(f"{TEXTES_DE_LOI.get(k, k)} {', '.join(v)}" for k, v in c["references"].items()),
    } for c in visibles]), hide_index=True, width="stretch", height=560)


# --- Comptes (RSSI) ------------------------------------------------------------------

DROITS = {"client": "Client : tout voir, sans rien modifier",
          "auditor": "Auditeur : tout voir, lancer un contrôle et suivre les corrections"}


def comptes() -> None:
    st.title("Comptes")
    st.write("Créer un accès pour un client ou un auditeur, ou le retirer. Cette page est réservée au RSSI.")
    if message := st.session_state.pop("message_compte", None):
        st.success(message)
    gauche, droite = st.columns([1, 1.15], gap="large")
    with gauche, st.container(key="panneau_nouveau_compte"):
        st.subheader("Nouveau compte")
        essai = st.session_state.get("comptes_crees", 0)  # nouvelle clé = formulaire vidé après une création
        with st.form(f"nouveau_compte_{essai}", border=False):
            identifiant = st.text_input("Identifiant", max_chars=30, placeholder="exemple : sara.alami").strip().lower()
            role = st.radio("Droits", list(DROITS), format_func=DROITS.get)
            code = st.text_input("Mot de passe", type="password", help="12 caractères au minimum")
            envoye = st.form_submit_button("Créer le compte", type="primary")
        if envoye:
            if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,29}", identifiant):
                st.error("L'identifiant doit avoir 3 à 30 caractères : lettres sans accent, chiffres, point ou tiret.")
            elif len(code) < 12:
                st.error("Le mot de passe doit avoir au moins 12 caractères.")
            else:
                try:
                    api.post("/api/v1/comptes", json={"identifiant": identifiant, "role": role, "mot_de_passe": code})
                except ApiError as err:
                    st.error("Cet identifiant existe déjà." if str(err).startswith("409")
                             else f"Le compte n'a pas été créé. Détail : {err}")
                else:
                    st.session_state["comptes_crees"] = essai + 1
                    st.session_state["message_compte"] = f"Compte {identifiant} créé. Lui transmettre son mot de passe."
                    st.rerun()
    with droite, st.container(key="panneau_comptes"):
        st.subheader("Comptes créés")
        existants = lire("/api/v1/comptes")
        if not existants:
            st.write("Aucun compte créé pour le moment.")
        for c in existants:
            with st.container(key=f"ligne_compte_{c['id']}"):
                c1, c2 = st.columns([2, 1], vertical_alignment="center")
                with c1:
                    html(f'<b>{escape(c["identifiant"])}</b><br><span class="doux petit">'
                         f'{NOMS_DES_ROLES[c["role"]]}, {"actif" if c["actif"] else "désactivé"}, '
                         f'créé le {quand(c["cree_le"])}</span>')
                if c2.button("Désactiver" if c["actif"] else "Réactiver", key=f"etat_compte_{c['id']}"):
                    try:
                        api.patch(f"/api/v1/comptes/{c['id']}", {"actif": not c["actif"]})
                    except ApiError as err:
                        st.error(f"Le compte n'a pas été modifié. Détail : {err}")
                    else:
                        st.session_state["message_compte"] = (
                            f"Compte {c['identifiant']} {'désactivé' if c['actif'] else 'réactivé'}.")
                        st.rerun()


# --- Connexion -----------------------------------------------------------------------

NOMS_DES_ROLES = {"auditor": "Auditeur", "rssi": "RSSI", "client": "Client"}


def connexion() -> None:
    _, milieu, _ = st.columns([1, 1.4, 1])
    with milieu:
        st.title("GRC Platform")
        st.write("Connexion pour l'auditeur, le client et le RSSI.")
        if st.session_state.pop("fin_de_session", False):
            st.info("La session est terminée. Se connecter de nouveau.")
        with st.form("connexion"):
            identifiant = st.text_input("Identifiant")
            code = st.text_input("Mot de passe", type="password")
            envoye = st.form_submit_button("Se connecter", type="primary")
        if not envoye:
            return
        try:
            compte = api.post("/api/v1/connexion", json={"identifiant": identifiant, "mot_de_passe": code})
        except ApiError as err:
            if str(err).startswith("401"):
                st.error("Identifiant ou mot de passe incorrect.")
            elif str(err).startswith("429"):
                st.error("Trop d'essais. Réessayer dans cinq minutes.")
            else:
                st.error(f"La connexion n'a pas pu se faire. Vérifier que le backend est démarré. Détail : {err}")
            return
        st.session_state.update(jeton=compte["jeton"], identifiant=compte["identifiant"])
        if compte["compte_de_depart"] and compte["role"] in PARTIES:
            st.session_state["code_signature"] = code  # ce mot de passe est aussi leur code de signature
        st.switch_page(PAGE_CONNEXION)  # la page d'accueil, une fois connecté


# --- Démarrage -----------------------------------------------------------------------

if not st.session_state.get("jeton"):
    # Toutes les adresses mènent à la connexion, par exemple après une actualisation de la page.
    PAGE_CONNEXION = st.Page(connexion, title="Connexion", default=True)
    autres = ("a-corriger", "equipements", "historique", "rapports", "regles", "comptes")
    st.navigation([PAGE_CONNEXION, *(st.Page(connexion, title="Connexion", url_path=u) for u in autres)],
                  position="hidden").run()
    st.stop()

ROLE = lire("/api/v1/me")["role"]
PEUT_MODIFIER = ROLE in ("auditor", "rssi")  # affichage seulement : l'API refuse aussi
PAGE_ACCUEIL = st.Page(accueil, title="Accueil", default=True)
PAGE_CORRIGER = st.Page(a_corriger, title="À corriger", url_path="a-corriger")
PAGE_EQUIPEMENTS = st.Page(equipements, title="Équipements", url_path="equipements")
page = st.navigation([PAGE_ACCUEIL, PAGE_CORRIGER, PAGE_EQUIPEMENTS,
                      st.Page(historique, title="Historique", url_path="historique"),
                      st.Page(rapports_certifies, title="Rapports certifiés", url_path="rapports"),
                      st.Page(regles_et_lois, title="Règles et lois", url_path="regles"),
                      *([st.Page(comptes, title="Comptes", url_path="comptes")] if ROLE == "rssi" else [])],
                     position="top")

with st.container(key="compte", horizontal=True, horizontal_alignment="right", vertical_alignment="center"):
    st.markdown(f"Connecté : **{st.session_state['identifiant']}** ({NOMS_DES_ROLES[ROLE]})", width="content")
    st.button("Se déconnecter", on_click=st.session_state.clear, type="tertiary")
AUDITS = lire("/api/v1/audits", limit=100)
page.run()
