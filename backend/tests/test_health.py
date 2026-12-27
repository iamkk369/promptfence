"""Baseline tests for the health endpoint.

These tests run against the FastAPI TestClient and require no external
service, database, or network access.
"""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_returns_http_200():
    response = client.get("/api/health")
    assert response.status_code == 200


def test_health_contains_expected_fields():
    response = client.get("/api/health")
    data = response.json()
    assert "status" in data
    assert "service" in data
    assert "version" in data


def test_health_status_is_ok():
    response = client.get("/api/health")
    data = response.json()
    assert data["status"] == "ok"


def test_health_service_and_version_are_strings():
    response = client.get("/api/health")
    data = response.json()
    assert isinstance(data["service"], str) and len(data["service"]) > 0
    assert isinstance(data["version"], str) and len(data["version"]) > 0