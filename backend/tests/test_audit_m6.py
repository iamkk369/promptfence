from __future__ import annotations

import os
import tempfile
import uuid
from datetime import timezone, timedelta

import pytest

from app.audit.models import AuditEvent, AuditEventType, ExecutionOutcome, utc_now, parse_timestamp
from app.audit.service import AuditService, reset_audit_service
from app.audit.correlation import generate_correlation_id, normalize_correlation_id, InvalidCorrelationIdError
from app.audit.redaction import redact_value, redact_mapping, redact_secrets
from app.audit.repository import AuditRepository
from app.api.audit import router as audit_router
from fastapi import FastAPI
from fastapi.testclient import TestClient


@pytest.fixture
def temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        yield path
    finally:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass


def test_persistence_and_reload(temp_db):
    service = AuditService(temp_db)
    service.initialize()
    event = AuditEvent(
        correlation_id="corr-1",
        invocation_id="inv-1",
        event_type=AuditEventType.TOOL_INVOCATION_RECEIVED,
        timestamp=utc_now(),
        tool_name="demo",
        operation="read",
        execution_outcome=ExecutionOutcome.NOT_EXECUTED,
        details={"safe": "value"},
    )
    service.record(event)
    service2 = AuditService(temp_db)
    service2.initialize()
    found = service2.get(event.event_id)
    assert found is not None
    assert found.correlation_id == "corr-1"
    assert found.event_type.value == "TOOL_INVOCATION_RECEIVED"


def test_correlation_missing_generated(temp_db):
    from app.audit.correlation import generate_correlation_id, normalize_correlation_id

    generated = generate_correlation_id()
    assert isinstance(generated, str) and len(generated) > 0
    valid = "12345678-1234-1234-1234-123456789abc"
    assert normalize_correlation_id(valid) == valid
    assert normalize_correlation_id(None) is not None


def test_redaction_nested(temp_db):
    from app.audit.redaction import redact_value, redact_mapping

    data = {"token": "secret", "nested": {"password": "pw"}, "items": [{"api_key": "k"}]}
    redacted = redact_mapping(data)
    assert redacted["token"] != "secret"
    assert redacted["nested"]["password"] != "pw"
    assert redacted["items"][0]["api_key"] != "k"


def test_utc_timestamps(temp_db):
    service = AuditService(temp_db)
    service.initialize()
    event = AuditEvent(correlation_id="c", invocation_id="i", event_type=AuditEventType.POLICY_ALLOWED, timestamp=utc_now())
    service.record(event)
    found = service.get(event.event_id)
    assert found.timestamp.tzinfo is not None
    assert found.timestamp.utcoffset().total_seconds() == 0


def test_multiple_events_retrieval(temp_db):
    service = AuditService(temp_db)
    service.initialize()
    for n in range(5):
        service.record(AuditEvent(correlation_id=f"c{n}", invocation_id=f"i{n}", event_type=AuditEventType.TOOL_INVOCATION_RECEIVED, timestamp=utc_now()))
    events = service.query(limit=10)
    assert len(events) == 5


def test_correlation_validation():
    generated = generate_correlation_id()
    assert normalize_correlation_id(generated) == generated
    assert len(generated) > 0


def test_redaction_nested_lists():
    data = {"secrets": [{"access_token": "abc"}, {"password": "def"}], "arr": ["Bearer xyz"]}
    red = redact_mapping(data)
    assert red["secrets"][0]["access_token"] == "[REDACTED]"
    assert red["secrets"][1]["password"] == "[REDACTED]"


def test_redaction_exception_message_not_leaked():
    from app.audit.redaction import safe_error_details, classify_exception
    exc = ValueError("secret password=abc")
    details = safe_error_details(exc)
    assert "secret password=abc" not in str(details)
    assert details["error_type"] == "ValueError"


def test_audit_api_list_and_filter(temp_db):
    reset_audit_service(temp_db)
    service = reset_audit_service(temp_db)
    service.record(AuditEvent(correlation_id="corr-api", invocation_id="inv", event_type=AuditEventType.TOOL_INVOCATION_RECEIVED, tool_name="demo", timestamp=utc_now()))
    app = FastAPI()
    app.include_router(audit_router)
    client = TestClient(app)
    r = client.get("/audit/events")
    assert r.status_code == 200
    assert r.json()["total"] >= 1
    r2 = client.get("/audit/events?tool_name=demo")
    assert r2.status_code == 200
    assert all(e["tool_name"] == "demo" for e in r2.json()["items"])
    reset_audit_service(None)


def test_audit_api_single_event(temp_db):
    service = reset_audit_service(temp_db)
    ev = AuditEvent(correlation_id="c", invocation_id="i", event_type=AuditEventType.POLICY_ALLOWED, timestamp=utc_now())
    service.record(ev)
    app = FastAPI()
    app.include_router(audit_router)
    client = TestClient(app)
    r = client.get(f"/audit/events/{ev.event_id}")
    assert r.status_code == 200
    assert r.json()["event_id"] == ev.event_id
    reset_audit_service(None)


def test_audit_api_pagination(temp_db):
    service = reset_audit_service(temp_db)
    for n in range(10):
        service.record(AuditEvent(correlation_id=f"c{n}", invocation_id=f"i{n}", event_type=AuditEventType.TOOL_INVOCATION_RECEIVED, timestamp=utc_now()))
    app = FastAPI()
    app.include_router(audit_router)
    client = TestClient(app)
    r = client.get("/audit/events?limit=3&offset=2")
    assert r.status_code == 200
    body = r.json()
    assert len(body["items"]) == 3
    assert body["limit"] == 3
    assert body["offset"] == 2
    reset_audit_service(None)


def test_audit_api_invalid_params(temp_db):
    reset_audit_service(temp_db)
    app = FastAPI()
    app.include_router(audit_router)
    client = TestClient(app)
    r = client.get("/audit/events?limit=0")
    assert r.status_code == 422
    r2 = client.get("/audit/events?event_type=NOT_REAL")
    assert r2.status_code == 422
    reset_audit_service(None)


def test_audit_api_readonly():
    methods = [r.methods for r in audit_router.routes]
    for m in methods:
        assert "POST" not in m and "DELETE" not in m and "PUT" not in m and "PATCH" not in m


def test_raw_content_minimization():
    from app.audit.redaction import build_safe_arguments
    args = {"document_id": "doc1", "body": "secret body text", "subject": "hello"}
    safe = build_safe_arguments("document_reader", args)
    assert "body" not in str(safe.get("safe_arguments", {}))
    assert "subject" not in str(safe.get("safe_arguments", {}))
    assert safe["safe_arguments"]["document_id"] == "doc1"


def test_redaction_value_types():
    assert redact_value(None) is None
    assert redact_value(True) is True
    assert redact_value(42) == 42
    assert redact_value({"api_key": "x"})["api_key"] == "[REDACTED]"
    assert redact_value(["Bearer abc"]) == ["[REDACTED]"]
