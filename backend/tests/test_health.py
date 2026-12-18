from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_home_returns_service_metadata():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {
        "project": "CyberSentinel",
        "status": "running",
        "version": "0.1.0",
    }


def test_health_returns_connected_when_db_succeeds():
    mock_conn = MagicMock()
    mock_ctx = MagicMock()
    mock_ctx.__enter__.return_value = mock_conn
    mock_ctx.__exit__.return_value = False

    with patch("app.main.engine.connect", return_value=mock_ctx):
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"api": "healthy", "database": "connected"}


def test_health_returns_unavailable_when_db_fails():
    with patch("app.main.engine.connect", side_effect=RuntimeError("db down")):
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"api": "running", "database": "unavailable"}
