"""Lecture et écriture du registre des rapports sur la blockchain.

Chaque partie utilise sa propre clé et son propre serveur (nœud). Le contrat est
déployé par l'auditeur à sa première transaction : son adresse se déduit donc de
celle de l'auditeur, et chacun peut la recalculer sans faire confiance aux autres.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import cached_property
from pathlib import Path
from typing import Any

from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError, Web3Exception
from web3.middleware import ExtraDataToPOAMiddleware
from web3.utils import get_create_address

_CONTRAT = json.loads(Path(__file__).with_name("contrat.json").read_text(encoding="utf-8"))
PARTIES = ("auditeur", "client", "rssi")
# Limite du protocole : une transaction ne dépasse pas 128 Kio.
TAILLE_MAX = 100_000

_ERREURS = {
    "NonAutorise": "cette partie n'a pas le droit de faire cette action",
    "EmpreinteIncorrecte": "l'empreinte ne correspond pas au rapport",
    "DejaDepose": "ce rapport est déjà enregistré",
    "DejaSigne": "cette partie a déjà signé ce rapport",
    "RapportInconnu": "rapport introuvable dans la blockchain",
}
_SELECTEURS = {Web3.to_hex(Web3.keccak(text=f"{nom}()")[:4]): texte for nom, texte in _ERREURS.items()}


class BlockchainError(Exception):
    """Blockchain injoignable ou opération refusée (message lisible)."""


class OperationRefusee(BlockchainError):
    """Le contrat a refusé l'opération."""


def canonique(rapport: dict[str, Any]) -> bytes:
    """Écriture unique d'un rapport : mêmes données => mêmes octets."""
    return json.dumps(rapport, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def emballer(rapport: dict[str, Any]) -> tuple[str, bytes]:
    contenu = gzip.compress(canonique(rapport), mtime=0)
    return "0x" + hashlib.sha256(contenu).hexdigest(), contenu


def deballer(contenu: bytes) -> dict[str, Any]:
    return json.loads(gzip.decompress(contenu))


def _instant(secondes: int) -> str | None:
    return datetime.fromtimestamp(secondes, tz=timezone.utc).isoformat() if secondes else None


@dataclass(frozen=True)
class Etat:
    numero: int
    empreinte: str
    depose_le: str
    signe_client: str | None
    signe_rssi: str | None


class Registre:
    """Accès d'une partie au registre, par son propre nœud."""

    def __init__(self, partie: str, rpc_url: str, public_file: Path, key_file: Path,
                 attente: float = 30.0, web3: Web3 | None = None, prix: int = 0):
        self.partie = partie
        self.public_file = public_file
        self.key_file = key_file
        self.attente = attente
        self.prix = prix  # transactions gratuites sur notre réseau privé
        self.w3 = web3 or Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 5},
                                                  exception_retry_configuration=None))
        if web3 is None:
            self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        self._verrou = threading.Lock()

    @cached_property
    def adresses(self) -> dict[str, str]:
        try:
            return json.loads(self.public_file.read_text(encoding="utf-8"))["adresses"]
        except (OSError, ValueError, KeyError) as err:
            raise BlockchainError("configuration de la blockchain introuvable") from err

    @cached_property
    def _compte(self):
        try:
            compte = self.w3.eth.account.from_key(self.key_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError) as err:
            raise BlockchainError("clé de signature introuvable") from err
        if compte.address != self.adresses[self.partie]:
            raise BlockchainError("la clé de signature ne correspond pas à cette partie")
        return compte

    @cached_property
    def contrat(self):
        adresse = get_create_address(self.adresses["auditeur"], 0)
        return self.w3.eth.contract(address=adresse, abi=_CONTRAT["abi"])

    def _appeler(self, action):
        """Traduit les erreurs techniques en messages lisibles."""
        try:
            return action()
        except BlockchainError:
            raise
        except ContractCustomError as err:
            code = str(err.data or err.message or "")[:10]
            raise OperationRefusee(_SELECTEURS.get(code, "opération refusée par le contrat")) from err
        except ContractLogicError as err:
            code = str(err.data or "")[:10]
            raise OperationRefusee(_SELECTEURS.get(code, "opération refusée par le contrat")) from err
        except (Web3Exception, OSError, ValueError) as err:
            raise BlockchainError(f"blockchain injoignable ({err.__class__.__name__})") from err

    def _envoyer(self, appel) -> dict[str, Any]:
        with self._verrou:
            tx = appel.build_transaction({
                "from": self._compte.address, "gasPrice": self.prix, "chainId": self.w3.eth.chain_id,
                "nonce": self.w3.eth.get_transaction_count(self._compte.address, "pending"),
            })
            recu = self.w3.eth.wait_for_transaction_receipt(
                self.w3.eth.send_raw_transaction(self._compte.sign_transaction(tx).raw_transaction),
                timeout=self.attente, poll_latency=0.3)
        if recu["status"] != 1:
            raise OperationRefusee("opération refusée par le contrat")
        return {"transaction": Web3.to_hex(recu["transactionHash"]), "bloc": recu["blockNumber"]}

    # --- Lecture

    def deploye(self) -> bool:
        return self._appeler(lambda: len(self.w3.eth.get_code(self.contrat.address)) > 0)

    def bloc(self) -> int:
        return self._appeler(lambda: self.w3.eth.block_number)

    def total(self) -> int:
        return self._appeler(lambda: self.contrat.functions.total().call()) if self.deploye() else 0

    def etat(self, numero: int) -> Etat:
        if not self.deploye():
            raise OperationRefusee(_ERREURS["RapportInconnu"])
        e = self._appeler(lambda: self.contrat.functions.etat(numero).call())
        return Etat(numero, Web3.to_hex(e[0]), _instant(e[1]), _instant(e[2]), _instant(e[3]))

    def rapport(self, numero: int) -> dict[str, Any]:
        """Rapport original, après contrôle de son empreinte."""
        etat = self.etat(numero)
        contenu = self._appeler(lambda: self.contrat.functions.contenu(numero).call())
        if "0x" + hashlib.sha256(contenu).hexdigest() != etat.empreinte:
            raise BlockchainError("le contenu lu ne correspond pas à son empreinte")
        return deballer(contenu)

    # --- Écriture

    def _deployer(self) -> None:
        usine = self.w3.eth.contract(abi=_CONTRAT["abi"], bytecode=_CONTRAT["bytecode"])
        self._envoyer(usine.constructor(self.adresses["client"], self.adresses["rssi"]))
        if not self.deploye():
            raise BlockchainError("le contrat n'est pas à l'adresse attendue")

    def deposer(self, rapport: dict[str, Any]) -> dict[str, Any]:
        """Enregistre et signe un rapport. Rejouable : un rapport déjà déposé n'est pas dupliqué."""
        empreinte, contenu = emballer(rapport)
        if len(contenu) > TAILLE_MAX:
            raise BlockchainError(f"rapport trop volumineux ({len(contenu)} octets, maximum {TAILLE_MAX})")

        def action():
            if not self.deploye():
                self._deployer()
            numero = self.contrat.functions.numeroDe(empreinte).call()
            recu = {"transaction": None, "bloc": None}
            if not numero:
                recu = self._envoyer(self.contrat.functions.deposer(empreinte, contenu))
                numero = self.contrat.functions.numeroDe(empreinte).call()
            return {"numero": numero, "empreinte": empreinte, **recu}

        return self._appeler(action)

    def signer(self, numero: int, empreinte: str) -> dict[str, Any]:
        return self._appeler(lambda: self._envoyer(self.contrat.functions.signer(numero, empreinte)))
