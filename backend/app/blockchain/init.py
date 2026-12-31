"""Prépare la blockchain au premier démarrage (service Docker « chain-init »).

Crée une clé de serveur et une clé de signature par partie, chacune dans son propre
volume, puis le bloc de départ. Ne fait rien si la blockchain existe déjà.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path

import rlp
from eth_account import Account
from eth_keys import keys

from .registre import PARTIES

UID = 1000  # utilisateur non-root des conteneurs


def _ecrire(chemin: Path, texte: str, mode: int) -> None:
    chemin.write_text(texte, encoding="utf-8")
    if hasattr(os, "chown"):
        os.chown(chemin, UID, UID)
    chemin.chmod(mode)


def genese(validateurs: list[str]) -> dict:
    """Bloc de départ : consensus QBFT entre les trois serveurs, transactions gratuites."""
    adresses = sorted(bytes.fromhex(v[2:]) for v in validateurs)
    extra = rlp.encode([b"\0" * 32, adresses, [], b"", []])
    return {
        "config": {"chainId": 20262, "berlinBlock": 0, "londonBlock": 0, "zeroBaseFee": True,
                   "qbft": {"epochlength": 30000, "blockperiodseconds": 2, "requesttimeoutseconds": 4}},
        "nonce": "0x0", "timestamp": "0x0", "gasLimit": "0x1fffffffffffff", "difficulty": "0x1",
        "mixHash": "0x63746963616c2062797a616e74696e65206661756c7420746f6c6572616e6365",
        "coinbase": "0x" + "0" * 40, "alloc": {}, "extraData": "0x" + extra.hex(),
    }


def preparer(racine: Path, hotes: dict[str, str]) -> bool:
    public = racine / "public"
    if (public / "parties.json").exists():
        return False
    adresses, validateurs, serveurs = {}, [], []
    for partie in PARTIES:
        dossier = racine / partie
        dossier.mkdir(parents=True, exist_ok=True)
        noeud = keys.PrivateKey(secrets.token_bytes(32))
        compte = Account.create()
        _ecrire(dossier / "noeud.key", noeud.to_hex(), 0o400)
        _ecrire(dossier / "signature.key", compte.key.hex(), 0o400)
        adresses[partie] = compte.address
        validateurs.append(noeud.public_key.to_checksum_address())
        serveurs.append(f"enode://{noeud.public_key.to_hex()[2:]}@{hotes[partie]}:30303")
        donnees = racine / f"noeud-{partie}"
        donnees.mkdir(parents=True, exist_ok=True)
        if hasattr(os, "chown"):
            os.chown(donnees, UID, UID)
            os.chown(dossier, UID, UID)
    public.mkdir(parents=True, exist_ok=True)
    _ecrire(public / "genesis.json", json.dumps(genese(validateurs), indent=2), 0o444)
    _ecrire(public / "serveurs.json", json.dumps(serveurs, indent=2), 0o444)
    # Écrit en dernier : sa présence signifie que la préparation est complète.
    _ecrire(public / "parties.json", json.dumps({"adresses": adresses}, indent=2), 0o444)
    return True


if __name__ == "__main__":
    cree = preparer(Path(sys.argv[1]), {p: os.environ[f"HOTE_{p.upper()}"] for p in PARTIES})
    print("blockchain préparée" if cree else "blockchain déjà prête")
