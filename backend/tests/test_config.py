from sqlalchemy.engine import make_url

from app.config import load_settings


def test_database_url_escapes_special_characters(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("DB_HOST", "database")
    monkeypatch.setenv("DB_PORT", "5432")
    monkeypatch.setenv("DB_NAME", "grc_db")
    monkeypatch.setenv("DB_USER", "grc_user")
    monkeypatch.setenv("DB_PASSWORD", "p@ss:w/rd%#")
    url = make_url(load_settings().database_url)
    assert url.host == "database"
    assert url.password == "p@ss:w/rd%#"
    assert url.database == "grc_db"


def test_sqlite_fallback_without_db_host(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("DB_HOST", raising=False)
    assert load_settings().database_url.startswith("sqlite")


def test_tokens_loaded_by_role(monkeypatch):
    monkeypatch.setenv("GRC_AUDITOR_TOKEN", "abc")
    monkeypatch.delenv("GRC_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("GRC_VIEWER_TOKEN", raising=False)
    assert load_settings().api_tokens == {"auditor": "abc"}
