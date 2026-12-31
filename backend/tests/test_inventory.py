from pathlib import Path

import pytest

from app.inventory import AssetType, InventoryError, load_inventory, parse_inventory

ROOT = Path(__file__).resolve().parents[2]


def _asset(**over):
    base = {"id": "srv-01", "name": "Serveur", "type": "linux_server",
            "source": {"connector": "file", "path": "srv.json"}}
    base.update(over)
    return base


def test_sample_inventory_is_valid():
    inv = load_inventory(ROOT / "config" / "inventory.yaml")
    assert len(inv.assets) == 9
    assert len(inv.enabled_assets) == 8
    assert inv.get("ad-corp").type is AssetType.ACTIVE_DIRECTORY


def test_missing_file_gives_empty_inventory(tmp_path):
    inv = load_inventory(tmp_path / "absent.yaml")
    assert inv.assets == []


def test_empty_file_gives_empty_inventory(tmp_path):
    f = tmp_path / "inventory.yaml"
    f.write_text("", encoding="utf-8")
    assert load_inventory(f).assets == []


def test_null_assets_list_is_accepted():
    inv = parse_inventory({"version": 1, "assets": None})
    assert inv.assets == []


def test_disabled_asset_is_excluded():
    inv = parse_inventory({"assets": [_asset(enabled=False)]})
    assert inv.enabled_assets == []


def test_duplicate_ids_rejected():
    with pytest.raises(InventoryError, match="dupliqué"):
        parse_inventory({"assets": [_asset(), _asset()]})


def test_unknown_asset_type_rejected():
    with pytest.raises(InventoryError, match="type"):
        parse_inventory({"assets": [_asset(type="mainframe")]})


def test_unknown_field_rejected():
    with pytest.raises(InventoryError):
        parse_inventory({"assets": [_asset(colour="blue")]})


def test_invalid_id_rejected():
    with pytest.raises(InventoryError, match="id"):
        parse_inventory({"assets": [_asset(id="Serveur Principal")]})


def test_plain_secret_in_source_rejected():
    src = {"connector": "file", "path": "a.json", "password": "hunter2"}
    with pytest.raises(InventoryError, match="secret"):
        parse_inventory({"assets": [_asset(source=src)]})


def test_secret_reference_by_env_var_accepted():
    src = {"connector": "file", "path": "a.json", "api_token_env": "SIEM_TOKEN"}
    inv = parse_inventory({"assets": [_asset(source=src)]})
    assert inv.assets[0].source.model_extra["api_token_env"] == "SIEM_TOKEN"


@pytest.mark.parametrize("path", ["../secret.json", "/etc/passwd", "a/../../b.json",
                                  "C:\\Windows\\win.ini", "\\\\server\\share\\a.json", "..\\x.json"])
def test_path_traversal_rejected(path):
    with pytest.raises(InventoryError, match="relatif"):
        parse_inventory({"assets": [_asset(source={"connector": "file", "path": path})]})


def test_web_connector_requires_http_url():
    with pytest.raises(InventoryError, match="url"):
        parse_inventory({"assets": [_asset(type="web_application",
                                           source={"connector": "web", "url": "ftp://x"})]})


def test_invalid_yaml_reported(tmp_path):
    f = tmp_path / "inventory.yaml"
    f.write_text("assets: [unclosed", encoding="utf-8")
    with pytest.raises(InventoryError, match="YAML"):
        load_inventory(f)
