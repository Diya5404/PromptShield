import os
import sys
import tempfile
import pytest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import config
from database.models import reset_engine
from security.rate_limiter import rate_limiter


@pytest.fixture()
def app_client(tmp_path, monkeypatch):
    """Creates an isolated Flask test client backed by a fresh temporary SQLite DB."""
    db_file = tmp_path / "test_promptshield.db"
    db_url = f"sqlite:///{str(db_file).replace(os.sep, '/')}"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(config, "DATABASE_URL", db_url)
    monkeypatch.setattr(config, "UPLOAD_FOLDER", str(upload_dir))
    monkeypatch.setattr(config, "GEMINI_API_KEY", "")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    reset_engine()
    rate_limiter.reset()

    from app import create_app

    flask_app = create_app({
        "TESTING": True,
        "DATABASE_URL": db_url,
        "CSRF_ENABLED": False,
    })

    with flask_app.test_client() as client:
        yield flask_app, client

    reset_engine()
    rate_limiter.reset()


@pytest.fixture()
def csrf_app_client(tmp_path, monkeypatch):
    """Test client with CSRF enforcement active."""
    db_file = tmp_path / "test_csrf.db"
    db_url = f"sqlite:///{str(db_file).replace(os.sep, '/')}"
    monkeypatch.setattr(config, "DATABASE_URL", db_url)
    reset_engine()
    rate_limiter.reset()

    from app import create_app

    flask_app = create_app({
        "TESTING": True,
        "DATABASE_URL": db_url,
        "CSRF_ENABLED": True,
    })

    with flask_app.test_client() as client:
        yield flask_app, client

    reset_engine()
    rate_limiter.reset()
