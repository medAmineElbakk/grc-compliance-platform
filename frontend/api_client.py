"""Client minimal de l'API GRC utilisé par le dashboard."""

from __future__ import annotations

import os
from typing import Any

import requests


class ApiError(Exception):
    pass


class GrcApi:
    def __init__(self, base_url: str | None = None, token: str | None = None, timeout: float = 120,
                 header: str = "X-API-Key"):
        self.base_url = (base_url or os.environ.get("API_URL", "http://localhost:8000")).rstrip("/")
        self.token = token if token is not None else os.environ.get("GRC_API_TOKEN", "")
        self.timeout = timeout
        self.header = header

    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        headers = kwargs.pop("headers", {})
        if self.token:
            headers[self.header] = self.token
        try:
            resp = requests.request(method, f"{self.base_url}{path}", headers=headers,
                                    timeout=self.timeout, **kwargs)
        except requests.RequestException as err:
            raise ApiError(f"API injoignable ({self.base_url}) : {err.__class__.__name__}") from err
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except ValueError:
                detail = resp.text
            raise ApiError(f"{resp.status_code} : {detail}")
        return resp

    def get(self, path: str, **params: Any) -> Any:
        clean = {k: v for k, v in params.items() if v not in (None, "", [])}
        return self._request("GET", path, params=clean).json()

    def post(self, path: str, **kwargs: Any) -> Any:
        return self._request("POST", path, **kwargs).json()

    def patch(self, path: str, payload: dict[str, Any]) -> Any:
        return self._request("PATCH", path, json=payload).json()

    def download(self, path: str, **params: Any) -> bytes:
        return self._request("GET", path, params=params).content


def partie(nom: str, code: str = "") -> GrcApi:
    """Service de signature du client ou du RSSI (sa clé, sa copie de la blockchain)."""
    url = os.environ.get(f"{nom.upper()}_URL", "http://localhost:8100")
    return GrcApi(url, code, timeout=45, header="X-Code")
