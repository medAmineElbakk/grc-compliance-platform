"""Contrôle d'accès par rôle (RBAC), par jeton d'API ou jeton de session (voir ``comptes.py``).

Trois niveaux : lecture < modification < administration.
- client, viewer : lecture des résultats, risques, inventaire et catalogue ;
- auditor, rssi  : lancent des audits, mettent à jour le registre des risques ;
- rssi seulement : crée et désactive les comptes ;
- admin          : consulte le journal d'activité.
Les jetons sont fournis par variables d'environnement (jamais dans le dépôt).
"""

from __future__ import annotations

import hmac
from typing import Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import APIKeyHeader

ROLE_RANK = {"viewer": 1, "client": 1, "auditor": 2, "rssi": 2, "admin": 3}

_api_key = APIKeyHeader(name="X-API-Key", auto_error=False)


def identify(token: str | None, tokens: dict[str, str]) -> str | None:
    if not token:
        return None
    match = None
    # Comparaison à temps constant sur tous les jetons.
    for role, expected in tokens.items():
        if hmac.compare_digest(token.encode(), expected.encode()):
            match = role
    return match


def _qui(request: Request, token: str | None) -> tuple[str, str]:
    """(nom, rôle) de la personne ou du programme qui appelle."""
    tokens: dict[str, str] = request.app.state.settings.api_tokens
    if not tokens:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "authentification non configurée (variables GRC_*_TOKEN)")
    role = identify(token, tokens)
    if role is not None:
        return role, role
    if token and "." in token:
        with request.app.state.db.session_factory() as session:
            trouve = request.app.state.connexions.identifier(session, token)
        if trouve:
            return trouve
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "jeton manquant, invalide ou expiré",
                        headers={"WWW-Authenticate": "API-Key"})


def require_role(minimum: str) -> Callable[..., str]:
    """Exige un niveau de droits et renvoie le nom à inscrire dans le journal."""
    def dependency(request: Request, token: str | None = Depends(_api_key)) -> str:
        nom, role = _qui(request, token)
        if ROLE_RANK[role] < ROLE_RANK[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"rôle '{minimum}' requis")
        request.state.role = role
        return nom

    return dependency


def require_rssi(request: Request, token: str | None = Depends(_api_key)) -> str:
    nom, role = _qui(request, token)
    if role != "rssi":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "réservé au RSSI")
    return nom
