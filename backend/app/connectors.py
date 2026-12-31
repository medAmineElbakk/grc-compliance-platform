"""Connecteurs de collecte (partie 04).

Interface commune : ``collect(asset) -> dict``. Les connecteurs sont en
lecture seule. Toute erreur est levée sous forme de ``CollectionError`` ;
le moteur l'isole pour qu'elle ne bloque pas les autres actifs.
"""

from __future__ import annotations

import json
import socket
import ssl
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import certifi
import requests
import yaml

from .inventory import Asset, ConnectorType


class CollectionError(Exception):
    """Échec technique de collecte (=> statut ERROR, pas NON_COMPLIANT)."""


class Connector(ABC):
    kind: ConnectorType

    @abstractmethod
    def collect(self, asset: Asset) -> dict[str, Any]:
        ...


class FileConnector(Connector):
    """Lit un export JSON/YAML produit par un collecteur en lecture seule."""

    kind = ConnectorType.FILE
    max_bytes = 5 * 1024 * 1024

    def __init__(self, evidence_dir: Path):
        self.evidence_dir = evidence_dir.resolve()

    def collect(self, asset: Asset) -> dict[str, Any]:
        rel = asset.source.path or ""
        path = (self.evidence_dir / rel).resolve()
        # Défense en profondeur contre la traversée de répertoire.
        if self.evidence_dir not in path.parents:
            raise CollectionError(f"chemin hors du dossier de preuves : {rel}")
        if not path.is_file():
            raise CollectionError(f"fichier de preuve introuvable : {rel}")
        if path.stat().st_size > self.max_bytes:
            raise CollectionError(f"fichier de preuve trop volumineux : {rel}")
        text = path.read_text(encoding="utf-8-sig")
        try:
            data = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
        except (json.JSONDecodeError, yaml.YAMLError) as err:
            raise CollectionError(f"preuve illisible ({rel}) : {err}") from err
        if not isinstance(data, dict):
            raise CollectionError(f"la preuve {rel} doit être un objet JSON")
        return data


_SECURITY_HEADERS = {
    "strict_transport_security": "strict-transport-security",
    "content_security_policy": "content-security-policy",
    "x_content_type_options": "x-content-type-options",
    "x_frame_options": "x-frame-options",
    "referrer_policy": "referrer-policy",
}


class WebConnector(Connector):
    """Vérification HTTP(S) en direct, sans authentification ni écriture."""

    kind = ConnectorType.WEB

    def __init__(self, timeout: float = 10.0, session: requests.Session | None = None):
        self.timeout = timeout
        self.session = session or requests.Session()
        self.session.headers["User-Agent"] = "grc-compliance-scanner/0.2"

    def _handshake(self, host: str, port: int, verify: bool) -> tuple[str | None, dict[str, Any]]:
        if verify:
            # Même magasin de certificats que requests (certifi), y compris sous Windows.
            context = ssl.create_default_context(cafile=certifi.where())
        else:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=self.timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return tls.version(), (tls.getpeercert() or {})

    def _tls_info(self, host: str, port: int) -> dict[str, Any]:
        try:
            version, cert = self._handshake(host, port, verify=True)
        except ssl.SSLCertVerificationError as err:
            # Certificat invalide : on relève quand même la version du protocole.
            version, _ = self._handshake(host, port, verify=False)
            return {"version": version, "certificate_valid": False,
                    "certificate_error": err.verify_message or str(err)}
        info: dict[str, Any] = {"version": version, "certificate_valid": True}
        expires = cert.get("notAfter")
        if expires:
            expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(expires), tz=timezone.utc)
            info["certificate_days_remaining"] = (expiry - datetime.now(timezone.utc)).days
        return info

    def collect(self, asset: Asset) -> dict[str, Any]:
        url = asset.source.url or ""
        parsed = urlparse(url)
        host = parsed.hostname or ""
        https_url = parsed._replace(scheme="https").geturl()
        http_url = parsed._replace(scheme="http").geturl()
        data: dict[str, Any] = {"url": url}

        try:
            resp = self.session.get(https_url, timeout=self.timeout, allow_redirects=True)
            data["https"] = True
            data["status_code"] = resp.status_code
        except requests.exceptions.SSLError:
            # HTTPS présent mais certificat refusé : HTTPS non conforme.
            data["https"] = False
            resp = None
            try:
                data["tls"] = self._tls_info(host, parsed.port or 443)
            except (OSError, ssl.SSLError) as err:
                data["tls_error"] = str(err)
        except requests.RequestException as err:
            raise CollectionError(f"site injoignable : {err.__class__.__name__}") from err

        if data["https"]:
            try:
                data["tls"] = self._tls_info(host, parsed.port or 443)
            except (OSError, ssl.SSLError) as err:
                data["tls_error"] = str(err)

        try:
            redirect = self.session.get(http_url, timeout=self.timeout, allow_redirects=False)
            location = redirect.headers.get("location", "")
            data["http_redirects_to_https"] = (
                redirect.status_code in (301, 302, 307, 308) and location.startswith("https://")
            )
        except requests.RequestException:
            # Port 80 fermé : aucune session en clair possible.
            data["http_redirects_to_https"] = True

        if resp is not None:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            data["headers"] = {key: name in headers for key, name in _SECURITY_HEADERS.items()}
            server = headers.get("server", "")
            data["server_banner_disclosed"] = any(ch.isdigit() for ch in server) or "x-powered-by" in headers
            cookies = list(resp.cookies)
            data["cookies"] = {
                "count": len(cookies),
                "all_secure": all(c.secure for c in cookies),
                "all_httponly": all(c.has_nonstandard_attr("HttpOnly") or c.has_nonstandard_attr("httponly")
                                    for c in cookies),
            }
        return data


class ConnectorRegistry:
    def __init__(self, connectors: list[Connector]):
        self._by_kind = {c.kind: c for c in connectors}

    def for_asset(self, asset: Asset) -> Connector:
        connector = self._by_kind.get(asset.source.connector)
        if connector is None:
            raise CollectionError(f"aucun connecteur '{asset.source.connector.value}' disponible")
        return connector


def default_registry(evidence_dir: Path, timeout: float = 10.0) -> ConnectorRegistry:
    return ConnectorRegistry([FileConnector(evidence_dir), WebConnector(timeout=timeout)])
