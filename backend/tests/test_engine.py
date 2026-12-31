import json
from pathlib import Path

import pytest
import requests

from app.catalog import load_catalog
from app.connectors import (
    CollectionError, ConnectorRegistry, FileConnector, WebConnector, default_registry,
)
from app.engine import ComplianceEngine, Status
from app.inventory import parse_inventory
from app.scoring import estimate_risk, summarize


@pytest.fixture
def catalog(project_dirs):
    _, policies = project_dirs
    return load_catalog(policies / "controls", policies / "frameworks.yaml")


def _engine(catalog, config: Path) -> ComplianceEngine:
    return ComplianceEngine(catalog, default_registry(config / "evidence"))


def _inv(*assets, frameworks=None):
    return parse_inventory({"organization": {"frameworks": frameworks or []}, "assets": list(assets)})


def _linux(asset_id="srv", path="srv.json", **extra):
    return {"id": asset_id, "name": asset_id, "type": "linux_server",
            "source": {"connector": "file", "path": path}, **extra}


def test_empty_inventory_runs_and_everything_is_not_applicable(catalog, project_dirs):
    config, _ = project_dirs
    outcome = _engine(catalog, config).run(_inv())
    assert len(outcome.results) == len(catalog.controls)
    assert {r.status for r in outcome.results} == {Status.NOT_APPLICABLE}
    summary = summarize(outcome.results)
    assert summary["overall"]["score"] is None
    assert summary["overall"]["applicable"] == 0


def test_sample_lab_audit(catalog, project_dirs):
    from app.inventory import load_inventory

    config, _ = project_dirs
    outcome = _engine(catalog, config).run(load_inventory(config / "inventory.yaml"))
    statuses = {r.status for r in outcome.results}
    assert Status.COMPLIANT in statuses and Status.NON_COMPLIANT in statuses
    assert outcome.collection_errors == {}
    by_key = {(r.control_id, r.asset_id): r for r in outcome.results}
    assert by_key[("IAM-001", "ad-corp")].status is Status.NON_COMPLIANT
    assert by_key[("IAM-001", "ad-corp")].evidence["observed"] == {"password_policy.min_length": 8}
    assert by_key[("NET-002", "fw-edge")].status is Status.COMPLIANT  # règle any-any désactivée
    assert by_key[("NET-003", "fw-edge")].status is Status.NON_COMPLIANT  # RDP exposé
    # HIPAA ne s'applique qu'aux actifs traitant des données de santé.
    assert "hipaa" in by_key[("DB-001", "db-patients")].frameworks
    assert "hipaa" not in by_key[("IAM-006", "ad-corp")].frameworks


def test_collection_error_is_isolated(catalog, project_dirs):
    config, _ = project_dirs
    (config / "evidence" / "good.json").write_text(json.dumps({"os": {"eol": False}}), encoding="utf-8")
    inv = _inv(_linux("broken", "absent.json"), _linux("good", "good.json"))
    outcome = _engine(catalog, config).run(inv)
    broken = [r for r in outcome.results if r.asset_id == "broken"]
    good = [r for r in outcome.results if r.asset_id == "good"]
    assert broken and all(r.status is Status.ERROR for r in broken)
    assert "broken" in outcome.collection_errors
    eol = next(r for r in good if r.control_id == "SYS-L04")
    assert eol.status is Status.COMPLIANT
    # Les preuves absentes donnent NOT_EVALUATED, jamais NON_COMPLIANT.
    others = [r for r in good if r.control_id not in ("SYS-L04", "SYS-L10")]
    assert all(r.status is Status.NOT_EVALUATED for r in others)


def test_unexpected_connector_exception_is_isolated(catalog, project_dirs):
    config, _ = project_dirs

    class Exploding(FileConnector):
        def collect(self, asset):
            raise RuntimeError("boom")

    engine = ComplianceEngine(catalog, ConnectorRegistry([Exploding(config / "evidence")]))
    outcome = engine.run(_inv(_linux()))
    assert outcome.collection_errors["srv"].startswith("erreur inattendue")


def test_when_condition_makes_control_not_applicable(catalog, project_dirs):
    config, _ = project_dirs
    (config / "evidence" / "srv.json").write_text(json.dumps({"disk_encryption": False}), encoding="utf-8")
    public = _engine(catalog, config).run(_inv(_linux(data_classes=["public"])))
    sensitive = _engine(catalog, config).run(_inv(_linux(data_classes=["health"])))
    get = lambda o: next(r for r in o.results if r.control_id == "SYS-L10")  # noqa: E731
    assert get(public).status is Status.NOT_APPLICABLE
    assert get(sensitive).status is Status.NON_COMPLIANT


def test_selected_frameworks_restrict_mappings(catalog, project_dirs):
    config, _ = project_dirs
    (config / "evidence" / "srv.json").write_text(json.dumps({"os": {"eol": True}}), encoding="utf-8")
    outcome = _engine(catalog, config).run(_inv(_linux(), frameworks=["iso27001"]))
    eol = next(r for r in outcome.results if r.control_id == "SYS-L04")
    assert eol.frameworks == ["iso27001"]


def test_file_connector_blocks_traversal(tmp_path):
    from app.inventory import Asset

    evidence = tmp_path / "evidence"
    evidence.mkdir()
    asset = Asset.model_construct(id="x", source=type("S", (), {"path": "../outside.json"})())
    with pytest.raises(CollectionError):
        FileConnector(evidence).collect(asset)


def test_file_connector_rejects_non_object(tmp_path):
    from app.inventory import parse_inventory as p

    (tmp_path / "list.json").write_text("[1, 2]", encoding="utf-8")
    asset = p({"assets": [_linux(path="list.json")]}).assets[0]
    with pytest.raises(CollectionError, match="objet"):
        FileConnector(tmp_path).collect(asset)


def test_scoring_excludes_not_applicable_and_weights_severity():
    rows = [
        {"status": "COMPLIANT", "severity": "critical", "frameworks": ["iso27001"], "asset_id": "a", "control_id": "X-1"},
        {"status": "NON_COMPLIANT", "severity": "low", "frameworks": ["iso27001"], "asset_id": "a", "control_id": "X-2"},
        {"status": "NOT_APPLICABLE", "severity": "critical", "frameworks": [], "asset_id": None, "control_id": "X-3"},
        {"status": "ERROR", "severity": "high", "frameworks": ["iso27001"], "asset_id": "a", "control_id": "X-4"},
    ]
    s = summarize(rows)
    assert s["overall"]["score"] == round(100 * 10 / 11, 1)
    assert s["overall"]["coverage"] == round(100 * 2 / 3, 1)
    assert s["by_framework"]["iso27001"]["applicable"] == 3
    assert s["non_compliant_by_severity"]["low"] == 1


def test_risk_matrix():
    assert estimate_risk("critical", "critical") == (5, 5, 25, "critical")
    assert estimate_risk("low", "low") == (2, 2, 4, "low")
    assert estimate_risk("high", "medium")[3] == "high"


class _FakeResponse:
    def __init__(self, status=200, headers=None, location=None):
        self.status_code = status
        self.headers = dict(headers or {})
        if location:
            self.headers["location"] = location
        self.cookies = requests.cookies.RequestsCookieJar()


class _FakeSession:
    def __init__(self):
        self.headers = {}

    def get(self, url, timeout, allow_redirects):
        if url.startswith("https://"):
            return _FakeResponse(headers={"Strict-Transport-Security": "max-age=1",
                                          "Server": "nginx/1.18.0"})
        return _FakeResponse(301, location="https://site.test/")


def test_web_connector_header_analysis(monkeypatch):
    from app.inventory import parse_inventory as p

    connector = WebConnector(session=_FakeSession())
    monkeypatch.setattr(connector, "_tls_info", lambda h, port: {"version": "TLSv1.3",
                                                                 "certificate_days_remaining": 90})
    asset = p({"assets": [{"id": "site", "name": "s", "type": "web_application",
                           "source": {"connector": "web", "url": "https://site.test"}}]}).assets[0]
    data = connector.collect(asset)
    assert data["https"] is True
    assert data["http_redirects_to_https"] is True
    assert data["headers"]["strict_transport_security"] is True
    assert data["headers"]["content_security_policy"] is False
    assert data["server_banner_disclosed"] is True
    assert data["tls"]["version"] == "TLSv1.3"
