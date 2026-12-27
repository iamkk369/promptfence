import os

from app.config import Settings


def test_defaults():
    s = Settings()
    assert s.app_name == "PromptFence"
    assert s.backend_port == 8000


def test_env_override(monkeypatch):
    monkeypatch.setenv("APP_NAME", "Custom")
    monkeypatch.setenv("BACKEND_PORT", "9000")
    s = Settings()
    assert s.app_name == "Custom"
    assert s.backend_port == 9000


def test_invalid_env_fails(monkeypatch):
    import pytest
    monkeypatch.setenv("BACKEND_PORT", "not-a-number")
    with pytest.raises(Exception):
        Settings()
