"""Service du client ou du RSSI : lit sa copie de la blockchain et signe avec sa clé.

Chaque partie fait tourner son propre service. Sa clé n'en sort jamais, et la
plateforme de l'auditeur n'y a pas accès.
"""

from __future__ import annotations

import hmac
import os
from dataclasses import asdict
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException

from .registre import BlockchainError, OperationRefusee, Registre


def create_app(registre: Registre, code: str) -> FastAPI:
    app = FastAPI(title=f"Service {registre.partie}", docs_url=None, redoc_url=None, openapi_url=None)

    def authentifier(x_code: str = Header("")) -> None:
        if not code or not hmac.compare_digest(x_code.encode(), code.encode()):
            raise HTTPException(401, "code d'accès incorrect")

    def lire(action):
        try:
            return action()
        except OperationRefusee as err:
            raise HTTPException(409, str(err)) from err
        except BlockchainError as err:
            raise HTTPException(503, str(err)) from err

    @app.get("/etat")
    def etat():
        return lire(lambda: {"partie": registre.partie, "bloc": registre.bloc(), "rapports": registre.total()})

    @app.get("/rapports/{numero}/etat")
    def etat_rapport(numero: int):
        return lire(lambda: asdict(registre.etat(numero)))

    @app.get("/rapports/{numero}", dependencies=[Depends(authentifier)])
    def rapport(numero: int):
        return lire(lambda: registre.rapport(numero))

    @app.post("/rapports/{numero}/signature", dependencies=[Depends(authentifier)])
    def signer(numero: int):
        def action():
            registre.rapport(numero)  # contrôle le contenu avant de signer
            return registre.signer(numero, registre.etat(numero).empreinte)
        return lire(action)

    return app


def depuis_environnement() -> FastAPI:
    partie = os.environ["PARTIE"]
    dossier = Path(os.environ.get("GRC_CHAIN_DIR", "/chain"))
    return create_app(Registre(partie, os.environ["GRC_CHAIN_RPC"], dossier / "public/parties.json",
                               dossier / "cle/signature.key"), os.environ.get("CODE_ACCES", ""))
