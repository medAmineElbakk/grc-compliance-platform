"""Comptes et sessions de connexion.

Trois comptes de départ viennent de ``.env`` : auditeur, rssi et client. Le RSSI crée les
autres, enregistrés dans la base : auditeurs ou clients, jamais un second RSSI.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Compte

COMPTES_DE_DEPART = {"auditeur": "auditor", "rssi": "rssi", "client": "client"}
RESERVES = {*COMPTES_DE_DEPART, "auditor", "viewer", "admin"}
DUREE_SESSION = 8 * 3600
ESSAIS_MAX, BLOCAGE = 5, 300


def hacher(mot_de_passe: str, sel: bytes | None = None) -> str:
    """Le mot de passe n'est jamais enregistré, seulement ce résultat qui ne s'inverse pas."""
    sel = sel or secrets.token_bytes(16)
    return f"{sel.hex()}${hashlib.scrypt(mot_de_passe.encode(), salt=sel, n=2**14, r=8, p=1).hex()}"


_FACTICE = hacher(secrets.token_hex(16))


def _correspond(mot_de_passe: str, hache: str) -> bool:
    return hmac.compare_digest(hacher(mot_de_passe, bytes.fromhex(hache.split("$")[0])), hache)


class TropDEssais(Exception):
    pass


class Connexions:
    """Vérifie les mots de passe et délivre des jetons de session signés.

    La clé et les compteurs d'échecs sont en mémoire : un redémarrage déconnecte tout le monde.
    """

    def __init__(self, mots_de_passe: dict[str, str]):
        self.mots_de_passe = mots_de_passe  # comptes de départ : rôle -> mot de passe
        self._cle = secrets.token_bytes(32)
        self._echecs: dict[str, tuple[int, float]] = {}

    def connecter(self, session: Session, identifiant: str, mot_de_passe: str) -> dict[str, Any] | None:
        identifiant = identifiant.strip().lower()
        nombre, dernier = self._echecs.get(identifiant, (0, 0.0))
        if time.time() - dernier > BLOCAGE:
            nombre = 0
        if nombre >= ESSAIS_MAX:
            raise TropDEssais
        role = self._role(session, identifiant, mot_de_passe)
        if role is None:
            if len(self._echecs) > 10_000:
                self._echecs.clear()
            self._echecs[identifiant] = (nombre + 1, time.time())
            return None
        self._echecs.pop(identifiant, None)
        depart = identifiant in COMPTES_DE_DEPART
        nom = role if depart else identifiant
        corps = base64.urlsafe_b64encode(json.dumps([nom, role, int(time.time()) + DUREE_SESSION]).encode()).decode()
        return {"jeton": f"{corps}.{self._signature(corps)}", "identifiant": identifiant, "role": role,
                "compte_de_depart": depart}

    def _role(self, session: Session, identifiant: str, mot_de_passe: str) -> str | None:
        if identifiant in COMPTES_DE_DEPART:
            role = COMPTES_DE_DEPART[identifiant]
            attendu = self.mots_de_passe.get(role, "")
            return role if attendu and hmac.compare_digest(mot_de_passe.encode(), attendu.encode()) else None
        compte = session.scalar(select(Compte).where(Compte.identifiant == identifiant))
        # Le calcul a lieu même si le compte n'existe pas : le temps de réponse ne révèle rien.
        correct = _correspond(mot_de_passe, compte.mot_de_passe if compte else _FACTICE)
        return compte.role if compte and compte.actif and correct else None

    def _signature(self, corps: str) -> str:
        return hmac.new(self._cle, corps.encode(), hashlib.sha256).hexdigest()

    def identifier(self, session: Session, jeton: str) -> tuple[str, str] | None:
        """(nom, rôle) d'un jeton valide. Un compte désactivé perd son accès tout de suite."""
        corps, _, signature = jeton.partition(".")
        if not hmac.compare_digest(signature.encode(), self._signature(corps).encode()):
            return None
        nom, role, fin = json.loads(base64.urlsafe_b64decode(corps))
        if fin < time.time():
            return None
        if nom not in RESERVES:
            compte = session.scalar(select(Compte).where(Compte.identifiant == nom))
            if compte is None or not compte.actif:
                return None
        return nom, role
