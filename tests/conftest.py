import os
from pathlib import Path

import pytest

os.environ["MEDSECURE_TLS"] = "0"
os.environ["MEDSECURE_DEBUG"] = "0"

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("MEDSECURE_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("MEDSECURE_TLS", "0")
    import config

    config.DATABASE_PATH = tmp_path / "test.db"
    config.KEYS_DIR = tmp_path / "keys"
    config.CERTS_DIR = tmp_path / "certs"
    config.UPLOAD_DIR = tmp_path / "uploads"
    config.RECEIVED_DIR = tmp_path / "received"
    config.MASTER_KEY_PATH = config.KEYS_DIR / "master.key"
    config.AUDIT_KEY_PATH = config.KEYS_DIR / "audit.hmac"
    config.TLS_CERT = config.CERTS_DIR / "server.crt"
    config.TLS_KEY = config.CERTS_DIR / "server.key"
    config.USE_TLS = False

    import app as app_module

    app_module.app.config["TESTING"] = True
    app_module.app.config["SESSION_COOKIE_SECURE"] = False
    app_module.bootstrap()
    return app_module.app.test_client()
