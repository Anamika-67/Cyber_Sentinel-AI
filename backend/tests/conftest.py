"""Pytest fixtures providing an isolated SQLite database per test module."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture(scope="module")
def isolated_db_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    db_file = tmp_path_factory.mktemp("cs_db") / "test_cybersentinel.db"
    os.environ["CYBERSENTINEL_DB_PATH"] = str(db_file)
    from backend import database
    from backend.security import auth_rate_limiter

    auth_rate_limiter.reset()
    database.init_db(db_file)
    yield db_file
    os.environ.pop("CYBERSENTINEL_DB_PATH", None)


@pytest.fixture(scope="module")
def client(isolated_db_path: Path) -> TestClient:
    from backend.main import app

    with TestClient(app) as test_client:
        yield test_client
