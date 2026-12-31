from pathlib import Path

import pytest
from pydantic import TypeAdapter, ValidationError

from app.catalog import CatalogError, load_catalog
from app.checks import Check, evaluate

ROOT = Path(__file__).resolve().parents[2]
adapter = TypeAdapter(Check)


def ev(check: dict, data: dict):
    return evaluate(adapter.validate_python(check), data).passed


DATA = {
    "a": {"n": 12, "flag": True, "off": False, "s": "No", "list": ["root"]},
    "rules": [
        {"source": "any", "destination": "any", "action": "allow", "enabled": True, "port": 443},
        {"source": "10.0.0.0/8", "destination": "db", "action": "allow", "enabled": True, "port": "3389"},
    ],
    "sources": {"x": True, "y": False},
}


@pytest.mark.parametrize("check,expected", [
    ({"path": "a.n", "operator": "gte", "value": 12}, True),
    ({"path": "a.n", "operator": "gt", "value": 12}, False),
    ({"path": "a.n", "operator": "lte", "value": 5}, False),
    ({"path": "a.s", "operator": "eq", "value": "no"}, True),  # casse ignorée
    ({"path": "a.s", "operator": "in", "value": ["yes", "no"]}, True),
    ({"path": "a.flag", "operator": "is_true"}, True),
    ({"path": "a.off", "operator": "is_false"}, True),
    ({"path": "a.list", "operator": "count_lte", "value": 1}, True),
    ({"path": "a.list", "operator": "contains", "value": "root"}, True),
    ({"path": "a.s", "operator": "regex", "value": "^N"}, True),
    ({"path": "sources", "operator": "all_true"}, False),
    ({"path": "rules", "operator": "none_match",
      "where": {"source": "any", "destination": "any", "action": "allow"}}, False),
    ({"path": "rules", "operator": "none_match",
      "where": {"port": ["23", "3389"], "source": "any"}}, True),
    ({"path": "rules", "operator": "all_match", "where": {"enabled": True}}, True),
])
def test_operators(check, expected):
    assert ev(check, DATA) is expected


@pytest.mark.parametrize("port,expected", [
    ("3389", False), (3389, False), ("any", False), ("*", False),
    ("20-25", False), ("20:25", False), ("443, 3389", False), (["443", "445"], False),
    ("443", True), ("8000-9000", True), ("80,443", True),
    ("WEB_PORTS", None), (None, None),  # illisible : jamais conforme par défaut
])
def test_net003_detects_every_way_to_open_a_port(port, expected):
    cat = load_catalog(ROOT / "policies" / "controls", ROOT / "policies" / "frameworks.yaml")
    check = cat.get("NET-003").check
    rule = {"source": "any", "port": port, "action": "allow", "enabled": True}
    assert evaluate(check, {"rules": [rule]}).passed is expected
    # Une règle désactivée ou limitée à une source précise n'expose rien.
    assert evaluate(check, {"rules": [{**rule, "enabled": False}]}).passed is True
    assert evaluate(check, {"rules": [{**rule, "source": "10.0.0.0/8"}]}).passed is True


def test_net003_missing_port_and_priority_of_a_proven_gap():
    cat = load_catalog(ROOT / "policies" / "controls", ROOT / "policies" / "frameworks.yaml")
    check = cat.get("NET-003").check
    no_port = {"source": "any", "action": "allow", "enabled": True}
    assert evaluate(check, {"rules": [no_port]}).passed is None
    assert evaluate(check, {"rules": [no_port, {**no_port, "port": "23"}]}).passed is False


@pytest.mark.parametrize("threshold,expected", [(0, False), (1, True), (3, True), (10, True), (11, False)])
def test_iam003_lockout_threshold(threshold, expected):
    cat = load_catalog(ROOT / "policies" / "controls", ROOT / "policies" / "frameworks.yaml")
    data = {"password_policy": {"lockout_threshold": threshold}}
    assert evaluate(cat.get("IAM-003").check, data).passed is expected


def test_missing_evidence_is_not_a_failure():
    assert ev({"path": "a.unknown", "operator": "is_true"}, DATA) is None


def test_wrong_type_is_not_a_failure():
    # "s" est une chaîne : comparaison numérique impossible => non évalué.
    assert ev({"path": "a.s", "operator": "gte", "value": 3}, DATA) is None
    # booléen attendu mais nombre fourni.
    assert ev({"path": "a.n", "operator": "is_true"}, DATA) is None


def test_bool_is_not_number():
    assert ev({"path": "a.flag", "operator": "gte", "value": 1}, DATA) is None


def test_all_combination():
    ok = {"path": "a.n", "operator": "eq", "value": 12}
    ko = {"path": "a.flag", "operator": "is_false"}
    missing = {"path": "nope", "operator": "exists"}
    assert ev({"all": [ok, ok]}, DATA) is True
    assert ev({"all": [ok, ko]}, DATA) is False
    assert ev({"all": [ok, missing]}, DATA) is None
    assert ev({"all": [ko, missing]}, DATA) is False


def test_any_combination():
    ok = {"path": "a.n", "operator": "eq", "value": 12}
    ko = {"path": "a.flag", "operator": "is_false"}
    missing = {"path": "nope", "operator": "exists"}
    assert ev({"any": [ko, ok]}, DATA) is True
    assert ev({"any": [ko, missing]}, DATA) is None
    assert ev({"any": [ko, ko]}, DATA) is False


@pytest.mark.parametrize("bad", [
    {"path": "a", "operator": "gte"},  # valeur manquante
    {"path": "a", "operator": "in", "value": "x"},  # liste attendue
    {"path": "a", "operator": "none_match"},  # where manquant
    {"path": "a", "operator": "none_match", "where": {"port": {"covers": ["21"]}}},
    {"path": "a", "operator": "none_match", "where": {"port": {"cover": [21]}}},
    {"path": "a", "operator": "unknown_op", "value": 1},
    {"path": "a", "operator": "regex", "value": "("},  # regex invalide
])
def test_invalid_checks_rejected(bad):
    with pytest.raises((ValidationError, Exception)):
        adapter.validate_python(bad)


def test_project_catalog_loads():
    cat = load_catalog(ROOT / "policies" / "controls", ROOT / "policies" / "frameworks.yaml")
    assert len(cat.controls) >= 60
    assert {"iso27001", "nist_csf", "law_09_08", "law_05_20", "hipaa", "iso27005"} <= set(cat.frameworks)
    ids = [c.id for c in cat.controls]
    assert len(ids) == len(set(ids))
    for c in cat.controls:
        assert c.remediation and c.objective and c.references


def test_framework_applicability_by_data_class():
    cat = load_catalog(ROOT / "policies" / "controls", ROOT / "policies" / "frameworks.yaml")
    db1 = cat.get("DB-001")
    assert "hipaa" in cat.frameworks_for(db1, ["health"])
    assert "hipaa" not in cat.frameworks_for(db1, ["personal"])
    assert "law_09_08" not in cat.frameworks_for(db1, ["public"])
    assert cat.frameworks_for(db1, ["health"], selected=["iso27001"]) == ["iso27001"]


def _write_controls(policies: Path, body: str) -> None:
    (policies / "controls" / "zz_extra.yaml").write_text(body, encoding="utf-8")


def test_duplicate_control_id_rejected(project_dirs):
    _, policies = project_dirs
    _write_controls(policies, """
controls:
  - id: IAM-001
    title: t
    objective: o
    applies_to: [firewall]
    check: {path: x, operator: is_true}
    severity: low
    remediation: r
""")
    with pytest.raises(CatalogError, match="dupliqué"):
        load_catalog(policies / "controls", policies / "frameworks.yaml")


def test_unknown_framework_rejected(project_dirs):
    _, policies = project_dirs
    _write_controls(policies, """
controls:
  - id: TST-001
    title: t
    objective: o
    applies_to: [firewall]
    check: {path: x, operator: is_true}
    severity: low
    remediation: r
    references: {pci_dss: ["1.1"]}
""")
    with pytest.raises(CatalogError, match="inconnu"):
        load_catalog(policies / "controls", policies / "frameworks.yaml")
