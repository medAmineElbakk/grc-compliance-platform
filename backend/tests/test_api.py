import json

from conftest import auth


def test_public_routes(client):
    assert client.get("/health").json()["status"] == "healthy"
    assert client.get("/").status_code == 200


def test_auth_required(client):
    assert client.get("/api/v1/audits").status_code == 401
    assert client.get("/api/v1/audits", headers={"X-API-Key": "wrong"}).status_code == 401


def test_rbac(client):
    assert client.get("/api/v1/me", headers=auth("viewer")).json()["role"] == "viewer"
    assert client.post("/api/v1/audits", headers=auth("viewer")).status_code == 403
    assert client.get("/api/v1/activity", headers=auth("auditor")).status_code == 403
    assert client.get("/api/v1/activity", headers=auth("admin")).status_code == 200


def test_no_tokens_configured_returns_503(settings):
    from dataclasses import replace

    from fastapi.testclient import TestClient

    from app.api import create_app

    with TestClient(create_app(replace(settings, api_tokens={}))) as c:
        assert c.get("/api/v1/me", headers={"X-API-Key": "x"}).status_code == 503
        assert c.get("/health").status_code == 200


def test_inventory_and_catalog_endpoints(client):
    inv = client.get("/api/v1/inventory", headers=auth("viewer")).json()
    assert inv["total"] == 9 and inv["enabled"] == 8
    controls = client.get("/api/v1/controls", params={"asset_type": "firewall"}, headers=auth("viewer")).json()
    assert controls and all("firewall" in c["applies_to"] for c in controls)
    fws = client.get("/api/v1/frameworks", headers=auth("viewer")).json()
    assert "hipaa" in fws


def test_inventory_validation_endpoint(client):
    ok = client.post("/api/v1/inventory/validate", content="assets: []",
                     headers={**auth("auditor"), "Content-Type": "text/plain"}).json()
    assert ok == {"valid": True, "assets": 0, "enabled": 0}
    bad = client.post("/api/v1/inventory/validate",
                      content="assets:\n  - {id: x1, name: n, type: nope, source: {connector: file, path: a}}",
                      headers={**auth("auditor"), "Content-Type": "text/plain"}).json()
    assert bad["valid"] is False and "type" in bad["error"]


def test_invalid_inventory_returns_422(client, settings):
    settings.inventory_file.write_text("assets: [{id: 'BAD ID'}]", encoding="utf-8")
    resp = client.post("/api/v1/audits", headers=auth("auditor"))
    assert resp.status_code == 422
    assert "inventaire invalide" in resp.json()["detail"]


def test_audit_lifecycle_and_reports(client):
    created = client.post("/api/v1/audits", headers=auth("auditor"))
    assert created.status_code == 201
    body = created.json()
    assert body["counts"]["NON_COMPLIANT"] > 0
    assert body["risks"]["created"] == body["counts"]["NON_COMPLIANT"]

    audits = client.get("/api/v1/audits", headers=auth("viewer")).json()
    assert audits[0]["id"] == body["id"]

    detail = client.get("/api/v1/audits/latest", headers=auth("viewer")).json()
    assert "by_framework" in detail["summary"]

    nc = client.get(f"/api/v1/audits/{body['id']}/results", params={"status": "NON_COMPLIANT"},
                    headers=auth("viewer")).json()
    assert nc and all(r["status"] == "NON_COMPLIANT" and r["remediation"] for r in nc)

    hipaa = client.get(f"/api/v1/audits/{body['id']}/results", params={"framework": "hipaa"},
                       headers=auth("viewer")).json()
    assert hipaa and all("hipaa" in r["frameworks"] for r in hipaa)

    report = client.get(f"/api/v1/audits/{body['id']}/report", params={"format": "json"},
                        headers=auth("viewer"))
    data = json.loads(report.content)
    assert all(r["status"] != "NOT_APPLICABLE" for r in data["results"])

    csv_report = client.get(f"/api/v1/audits/{body['id']}/report", params={"format": "csv"},
                            headers=auth("viewer"))
    assert csv_report.headers["content-type"].startswith("text/csv")
    assert "attachment" in csv_report.headers["content-disposition"]
    assert csv_report.text.lstrip("﻿").startswith("control_id;")

    assert client.get("/api/v1/audits/9999", headers=auth("viewer")).status_code == 404
    assert client.get("/api/v1/audits/abc", headers=auth("viewer")).status_code == 422


def test_risk_register_follows_remediation(client, settings):
    client.post("/api/v1/audits", headers=auth("auditor"))
    risks = client.get("/api/v1/risks", headers=auth("viewer")).json()
    ad_len = next(r for r in risks if r["control_id"] == "IAM-001")
    assert ad_len["status"] == "open" and ad_len["level"] == "critical"  # high x critical = 20
    assert risks == sorted(risks, key=lambda r: (-r["score"], r["id"]))

    # Correction de l'écart => clôture automatique au prochain audit.
    evidence = settings.evidence_dir / "ad-corp.json"
    data = json.loads(evidence.read_text(encoding="utf-8"))
    data["password_policy"]["min_length"] = 14
    evidence.write_text(json.dumps(data), encoding="utf-8")
    client.post("/api/v1/audits", headers=auth("auditor"))
    closed = next(r for r in client.get("/api/v1/risks", headers=auth("viewer")).json()
                  if r["control_id"] == "IAM-001")
    assert closed["status"] == "closed" and closed["closed_at"]

    # Régression => réouverture.
    data["password_policy"]["min_length"] = 6
    evidence.write_text(json.dumps(data), encoding="utf-8")
    client.post("/api/v1/audits", headers=auth("auditor"))
    reopened = next(r for r in client.get("/api/v1/risks", headers=auth("viewer")).json()
                    if r["control_id"] == "IAM-001")
    assert reopened["status"] == "open" and reopened["id"] == ad_len["id"]


def test_risk_update_and_activity_log(client):
    client.post("/api/v1/audits", headers=auth("auditor"))
    risk = client.get("/api/v1/risks", headers=auth("viewer")).json()[0]
    assert client.patch(f"/api/v1/risks/{risk['id']}", json={"status": "accepted"},
                        headers=auth("viewer")).status_code == 403
    resp = client.patch(f"/api/v1/risks/{risk['id']}",
                        json={"status": "in_treatment", "treatment": "reduce", "owner": "RSSI",
                              "due_date": "2027-03-31", "likelihood": 2, "impact": 3},
                        headers=auth("auditor"))
    assert resp.status_code == 200
    updated = resp.json()
    assert updated["score"] == 6 and updated["level"] == "medium" and updated["manual_assessment"]
    assert client.patch(f"/api/v1/risks/{risk['id']}", json={"likelihood": 9},
                        headers=auth("auditor")).status_code == 422
    assert client.patch(f"/api/v1/risks/{risk['id']}", json={"status": "bogus"},
                        headers=auth("auditor")).status_code == 422

    # La réévaluation manuelle n'est pas écrasée par l'audit suivant.
    client.post("/api/v1/audits", headers=auth("auditor"))
    again = next(r for r in client.get("/api/v1/risks", headers=auth("viewer")).json() if r["id"] == risk["id"])
    assert again["score"] == 6 and again["status"] == "in_treatment"

    actions = [a["action"] for a in client.get("/api/v1/activity", headers=auth("admin")).json()]
    assert "audit.run" in actions and "risk.update" in actions


def test_csv_formula_injection_neutralised():
    from app.api import _csv_safe

    assert _csv_safe("=cmd|' /C calc'!A0").startswith("'=")
    assert _csv_safe("normal") == "normal"
    assert _csv_safe({"a": 1}) == '{"a": 1}'


def test_client_reads_but_cannot_modify(client):
    """L'auditeur et le RSSI modifient ; le client lit seulement."""
    assert client.post("/api/v1/audits", headers=auth("client")).status_code == 403
    assert client.post("/api/v1/audits", headers=auth("rssi")).status_code == 201
    assert client.get("/api/v1/audits/latest", headers=auth("client")).json()["triggered_by"] == "rssi"
    risque = client.get("/api/v1/risks", headers=auth("client")).json()[0]["id"]
    url = f"/api/v1/risks/{risque}"
    assert client.patch(url, json={"status": "in_treatment"}, headers=auth("client")).status_code == 403
    assert client.patch(url, json={"status": "in_treatment"}, headers=auth("rssi")).status_code == 200
