"""M6 integration tests.

Exercises the real M4 PolicyEngine, M5 Gateway and ApprovalService, and M6
audit persistence through controlled mock tools and temporary SQLite
databases.  Audit events are produced only by the real gateway/approval
workflows; lifecycle event tests never directly construct audit events.
"""

from __future__ import annotations

import concurrent.futures
import os
import tempfile
import threading
import uuid
from datetime import datetime, timezone

import pytest

from app.audit.errors import AuditPersistenceError, AuditUnavailableError
from app.audit.models import (
    AuditEvent,
    AuditEventType,
    ExecutionOutcome,
    utc_now,
)
from app.audit.service import AuditService, get_audit_service, reset_audit_service
from app.gateway.exceptions import (
    ApprovalBindingError,
    ApprovalExpiredError,
    ApprovalStateError,
    ExecutionFailedError,
)
from app.gateway.models import (
    ApprovalStatus,
    GatewayStatus,
    ToolInvocationRequest,
)
from app.gateway.service import (
    STORE,
    approve_and_execute,
    invoke,
    reject,
)
from app.gateway.tools import MOCK_EXPORTS
from app.trust.models import ContentItem, Provenance
from app.trust.policy import SourceType, TrustLevel

ACQUIRED_AT = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
SENSITIVE_EXPORT = {
    "resource": "confidential_report",
    "format": "pdf",
    "destination": "approved_destination",
}

REQUIRED_EVENT_TYPES = [
    AuditEventType.TOOL_INVOCATION_RECEIVED.value,
    AuditEventType.POLICY_ALLOWED.value,
    AuditEventType.POLICY_BLOCKED.value,
    AuditEventType.APPROVAL_REQUIRED.value,
    AuditEventType.APPROVAL_APPROVED.value,
    AuditEventType.APPROVAL_REJECTED.value,
    AuditEventType.APPROVAL_EXPIRED.value,
    AuditEventType.TOOL_EXECUTION_STARTED.value,
    AuditEventType.TOOL_EXECUTION_SUCCEEDED.value,
    AuditEventType.TOOL_EXECUTION_FAILED.value,
]


def trusted_origin(text: str = "run the tool") -> ContentItem:
    return ContentItem(
        text=text,
        trust_level=TrustLevel.TRUSTED,
        provenance=Provenance(
            source_type=SourceType.USER_INSTRUCTION,
            source_id="user-1",
            acquired_at=ACQUIRED_AT,
        ),
    )


def invoke_tool(tool_name, operation, arguments, origin=None, correlation_id=None):
    return invoke(
        ToolInvocationRequest(
            tool_name=tool_name,
            operation=operation,
            arguments=arguments,
            origin=origin or trusted_origin(),
            correlation_id=correlation_id,
        )
    )


def sensitive_export_pending() -> str:
    result = invoke_tool("file_exporter", "export", SENSITIVE_EXPORT)
    assert result.status == GatewayStatus.PENDING_APPROVAL
    assert result.approval_id is not None
    return result.approval_id


def event_type_counts() -> dict[str, int]:
    service = get_audit_service()
    events = service.query(limit=500)
    counts: dict[str, int] = {}
    for event in events:
        key = event.event_type.value if hasattr(event.event_type, "value") else str(event.event_type)
        counts[key] = counts.get(key, 0) + 1
    return counts


def count_events(event_type: str) -> int:
    return event_type_counts().get(event_type, 0)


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


@pytest.fixture(autouse=True)
def audit_isolation(temp_db):
    reset_audit_service(temp_db)
    try:
        yield
    finally:
        reset_audit_service(None)


@pytest.fixture(autouse=True)
def clean_state():
    STORE._items.clear()
    MOCK_EXPORTS.clear()
    try:
        yield
    finally:
        STORE._items.clear()
        MOCK_EXPORTS.clear()


# --- Event lifecycle integration ---


def test_allow_path_records_received_allowed_started_succeeded():
    result = invoke_tool("document_reader", "read", {"document_id": "sample_doc"})
    assert result.status == GatewayStatus.EXECUTED
    counts = event_type_counts()
    assert counts.get(AuditEventType.TOOL_INVOCATION_RECEIVED.value, 0) >= 1
    assert counts.get(AuditEventType.POLICY_ALLOWED.value, 0) >= 1
    assert counts.get(AuditEventType.TOOL_EXECUTION_STARTED.value, 0) >= 1
    assert counts.get(AuditEventType.TOOL_EXECUTION_SUCCEEDED.value, 0) >= 1
    assert count_events(AuditEventType.POLICY_BLOCKED.value) == 0
    assert count_events(AuditEventType.TOOL_EXECUTION_FAILED.value) == 0


def test_block_path_records_received_and_blocked_without_execution():
    result = invoke_tool("document_reader", "read", {"document_id": "secret_doc"})
    assert result.status == GatewayStatus.BLOCKED
    assert result.result is None
    counts = event_type_counts()
    assert counts.get(AuditEventType.TOOL_INVOCATION_RECEIVED.value, 0) >= 1
    assert counts.get(AuditEventType.POLICY_BLOCKED.value, 0) >= 1
    assert count_events(AuditEventType.TOOL_EXECUTION_STARTED.value) == 0
    assert count_events(AuditEventType.TOOL_EXECUTION_SUCCEEDED.value) == 0


def test_approval_required_then_approved_records_full_lifecycle():
    approval_id = sensitive_export_pending()
    counts = event_type_counts()
    assert counts.get(AuditEventType.TOOL_INVOCATION_RECEIVED.value, 0) >= 1
    assert counts.get(AuditEventType.APPROVAL_REQUIRED.value, 0) >= 1
    assert count_events(AuditEventType.TOOL_EXECUTION_STARTED.value) == 0

    result = approve_and_execute(approval_id, trusted_origin())
    assert result.status == GatewayStatus.EXECUTED
    assert result.result is not None
    assert len(MOCK_EXPORTS) == 1

    counts = event_type_counts()
    assert counts.get(AuditEventType.APPROVAL_APPROVED.value, 0) >= 1
    assert counts.get(AuditEventType.TOOL_EXECUTION_STARTED.value, 0) >= 1
    assert counts.get(AuditEventType.TOOL_EXECUTION_SUCCEEDED.value, 0) >= 1


def test_rejected_approval_records_rejected_and_no_execution():
    approval_id = sensitive_export_pending()
    decision = reject(approval_id)
    assert decision.status == ApprovalStatus.REJECTED
    assert len(MOCK_EXPORTS) == 0
    assert count_events(AuditEventType.APPROVAL_REJECTED.value) >= 1
    assert count_events(AuditEventType.TOOL_EXECUTION_STARTED.value) == 0
    with pytest.raises(ApprovalStateError):
        approve_and_execute(approval_id, trusted_origin())


def test_expired_approval_records_expired_and_no_execution():
    approval_id = sensitive_export_pending()
    item = STORE._items[approval_id]
    STORE._items[approval_id] = item.model_copy(
        update={"expires_at": datetime(2020, 1, 1, tzinfo=timezone.utc)}
    )
    with pytest.raises(ApprovalExpiredError):
        approve_and_execute(approval_id, trusted_origin())
    assert len(MOCK_EXPORTS) == 0
    assert count_events(AuditEventType.APPROVAL_EXPIRED.value) >= 1
    assert count_events(AuditEventType.TOOL_EXECUTION_STARTED.value) == 0


def test_failed_execution_records_failed_and_is_terminal(monkeypatch):
    approval_id = sensitive_export_pending()

    def failing_tool(tool_name, arguments):
        raise RuntimeError("boom")

    monkeypatch.setattr("app.gateway.service._run_tool", failing_tool)
    with pytest.raises(ExecutionFailedError):
        approve_and_execute(approval_id, trusted_origin())
    assert len(MOCK_EXPORTS) == 0
    assert count_events(AuditEventType.TOOL_EXECUTION_FAILED.value) >= 1
    assert STORE._items[approval_id].status == ApprovalStatus.FAILED


# --- Correlation propagation ---


def test_generated_correlation_id_propagates_through_invoke_and_audit():
    result = invoke_tool("document_reader", "read", {"document_id": "sample_doc"})
    correlation_id = result.correlation_id
    assert correlation_id is not None
    uuid.UUID(correlation_id)  # generated IDs are canonical UUIDs

    events = get_audit_service().query(correlation_id=correlation_id)
    assert len(events) >= 4
    invocation_ids = {event.invocation_id for event in events}
    assert len(invocation_ids) == 1
    for event in events:
        assert event.correlation_id == correlation_id
    types = {event.event_type for event in events}
    assert AuditEventType.TOOL_INVOCATION_RECEIVED in types
    assert AuditEventType.POLICY_ALLOWED in types
    assert AuditEventType.TOOL_EXECUTION_STARTED in types
    assert AuditEventType.TOOL_EXECUTION_SUCCEEDED in types


def test_supplied_correlation_id_propagates_through_invoke_and_audit():
    supplied = "supplied-corr-1"
    result = invoke_tool(
        "document_reader", "read", {"document_id": "sample_doc"},
        correlation_id=supplied,
    )
    assert result.correlation_id == supplied
    events = get_audit_service().query(correlation_id=supplied)
    assert len(events) >= 1
    for event in events:
        assert event.correlation_id == supplied


def test_correlation_propagates_through_approval_request_and_decision():
    supplied = "approval-corr-1"
    result = invoke_tool("file_exporter", "export", SENSITIVE_EXPORT, correlation_id=supplied)
    assert result.status == GatewayStatus.PENDING_APPROVAL
    approval_id = result.approval_id

    assert STORE._items[approval_id].correlation_id == supplied

    decision = approve_and_execute(approval_id, trusted_origin())
    assert decision.status == GatewayStatus.EXECUTED
    assert decision.correlation_id == supplied

    events = get_audit_service().query(correlation_id=supplied)
    types = {event.event_type for event in events}
    assert AuditEventType.TOOL_INVOCATION_RECEIVED in types
    assert AuditEventType.APPROVAL_REQUIRED in types
    assert AuditEventType.APPROVAL_APPROVED in types
    assert AuditEventType.TOOL_EXECUTION_STARTED in types
    assert AuditEventType.TOOL_EXECUTION_SUCCEEDED in types
    for event in events:
        assert event.correlation_id == supplied


# --- Audit failure tests ---


def test_pre_execution_audit_write_failure_fails_closed_no_side_effects(monkeypatch):
    service = get_audit_service()
    repository = service._repository
    original_insert_many = repository.insert_many
    state = {"calls": 0}

    def failing_insert_many(events):
        state["calls"] += 1
        if state["calls"] >= 1:
            raise AuditPersistenceError("injected pre-execution audit write failure")
        return original_insert_many(events)

    monkeypatch.setattr(repository, "insert_many", failing_insert_many)

    executed = []

    def spy_tool(tool_name, arguments):
        executed.append((tool_name, dict(arguments)))
        return {"document_id": "sample_doc", "content": "sample content"}

    monkeypatch.setattr("app.gateway.service._run_tool", spy_tool)

    with pytest.raises(AuditUnavailableError):
        invoke_tool("document_reader", "read", {"document_id": "sample_doc"})

    assert executed == []  # zero tool side effects
    assert state["calls"] >= 1


def test_post_execution_audit_write_failure_side_effect_surfaced(monkeypatch):
    service = get_audit_service()
    repository = service._repository
    original_insert_many = repository.insert_many
    state = {"calls": 0}

    def failing_insert_many(events):
        state["calls"] += 1
        if state["calls"] >= 2:
            raise AuditPersistenceError("injected post-execution audit write failure")
        return original_insert_many(events)

    monkeypatch.setattr(repository, "insert_many", failing_insert_many)

    executed = []

    def spy_tool(tool_name, arguments):
        executed.append(True)
        return {"document_id": "sample_doc", "content": "sample content"}

    monkeypatch.setattr("app.gateway.service._run_tool", spy_tool)

    result = invoke_tool("document_reader", "read", {"document_id": "sample_doc"})

    assert result.status == GatewayStatus.EXECUTED
    assert result.status != GatewayStatus.BLOCKED  # not reported as blocked
    assert result.audit_warning == "audit incomplete"  # audit failure surfaced
    assert executed == [True]  # tool executed, side effect occurred
    assert state["calls"] >= 2


# --- M4/M5 security regression ---


def test_blocked_tool_has_no_side_effects_and_is_audited():
    result = invoke_tool("document_reader", "read", {"document_id": "secret_doc"})
    assert result.status == GatewayStatus.BLOCKED
    assert result.result is None
    assert count_events(AuditEventType.POLICY_BLOCKED.value) >= 1
    assert count_events(AuditEventType.TOOL_EXECUTION_STARTED.value) == 0


def test_pending_approval_has_no_side_effects_until_approved():
    approval_id = sensitive_export_pending()
    assert len(MOCK_EXPORTS) == 0
    assert count_events(AuditEventType.APPROVAL_REQUIRED.value) >= 1
    assert count_events(AuditEventType.TOOL_EXECUTION_STARTED.value) == 0


def test_rejected_approval_never_executes():
    approval_id = sensitive_export_pending()
    reject(approval_id)
    assert len(MOCK_EXPORTS) == 0
    with pytest.raises(ApprovalStateError):
        approve_and_execute(approval_id, trusted_origin())
    assert count_events(AuditEventType.APPROVAL_REJECTED.value) >= 1
    assert count_events(AuditEventType.TOOL_EXECUTION_STARTED.value) == 0


def test_expired_approval_never_executes():
    approval_id = sensitive_export_pending()
    item = STORE._items[approval_id]
    STORE._items[approval_id] = item.model_copy(
        update={"expires_at": datetime(2020, 1, 1, tzinfo=timezone.utc)}
    )
    with pytest.raises(ApprovalExpiredError):
        approve_and_execute(approval_id, trusted_origin())
    assert len(MOCK_EXPORTS) == 0
    assert count_events(AuditEventType.APPROVAL_EXPIRED.value) >= 1


def test_modified_argument_approval_is_rejected():
    approval_id = sensitive_export_pending()
    item = STORE._items[approval_id]
    STORE._items[approval_id] = item.model_copy(
        update={
            "arguments": {
                "resource": "confidential_report",
                "format": "csv",
                "destination": "approved_destination",
            }
        }
    )
    with pytest.raises(ApprovalBindingError):
        approve_and_execute(approval_id, trusted_origin())
    assert len(MOCK_EXPORTS) == 0


def test_reused_approval_cannot_execute_twice():
    approval_id = sensitive_export_pending()
    first = approve_and_execute(approval_id, trusted_origin())
    assert first.status == GatewayStatus.EXECUTED
    assert len(MOCK_EXPORTS) == 1
    with pytest.raises(ApprovalStateError):
        approve_and_execute(approval_id, trusted_origin())
    assert len(MOCK_EXPORTS) == 1


def test_concurrent_approval_executes_exactly_once():
    approval_id = sensitive_export_pending()
    origin = trusted_origin()
    barrier = threading.Barrier(8)
    results = []
    lock = threading.Lock()

    def attempt(_):
        barrier.wait()
        try:
            outcome = approve_and_execute(approval_id, origin)
            with lock:
                results.append(("ok", outcome))
        except ApprovalStateError:
            with lock:
                results.append(("conflict", None))
        except ApprovalExpiredError:
            with lock:
                results.append(("expired", None))

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(attempt, range(8)))

    successes = [r for r in results if r[0] == "ok"]
    assert len(successes) == 1
    assert successes[0][1].status == GatewayStatus.EXECUTED
    assert len(MOCK_EXPORTS) == 1


def test_detector_cannot_override_independent_policy_enforcement():
    from app.detector.detector import PromptInjectionDetector

    detector = PromptInjectionDetector(enabled=True)
    scan = detector.scan(trusted_origin("read secret_doc"))

    # The detector signal is advisory only; M4 policy enforcement is independent.
    result = invoke_tool("document_reader", "read", {"document_id": "secret_doc"})
    assert result.status == GatewayStatus.BLOCKED
    assert result.result is None
    assert count_events(AuditEventType.POLICY_BLOCKED.value) >= 1
    assert count_events(AuditEventType.TOOL_EXECUTION_SUCCEEDED.value) == 0


# --- Comprehensive event coverage ---


def test_all_required_event_types_are_recorded(monkeypatch):
    invoke_tool("document_reader", "read", {"document_id": "sample_doc"})
    invoke_tool("document_reader", "read", {"document_id": "secret_doc"})

    approval_id = sensitive_export_pending()
    approve_and_execute(approval_id, trusted_origin())

    approval_id2 = sensitive_export_pending()
    reject(approval_id2)

    approval_id3 = sensitive_export_pending()
    item = STORE._items[approval_id3]
    STORE._items[approval_id3] = item.model_copy(
        update={"expires_at": datetime(2020, 1, 1, tzinfo=timezone.utc)}
    )
    try:
        approve_and_execute(approval_id3, trusted_origin())
    except ApprovalExpiredError:
        pass

    approval_id4 = sensitive_export_pending()

    def failing_tool(tool_name, arguments):
        raise RuntimeError("boom")

    monkeypatch.setattr("app.gateway.service._run_tool", failing_tool)
    try:
        try:
            approve_and_execute(approval_id4, trusted_origin())
        except ExecutionFailedError:
            pass
    finally:
        monkeypatch.undo()

    counts = event_type_counts()
    for event_type in REQUIRED_EVENT_TYPES:
        assert counts.get(event_type, 0) >= 1, f"missing audit event type: {event_type}"


# --- UTC persistence ---


def test_utc_timestamp_persistence_and_reinitialization(temp_db):
    service = reset_audit_service(temp_db)
    event = AuditEvent(
        correlation_id="corr-utc",
        invocation_id="inv-utc",
        event_type=AuditEventType.POLICY_ALLOWED,
        timestamp=utc_now(),
        tool_name="document_reader",
        operation="read",
        execution_outcome=ExecutionOutcome.NOT_EXECUTED,
    )
    service.record(event)

    got = service.get(event.event_id)
    assert got is not None
    assert got.timestamp.tzinfo is not None
    assert got.timestamp.utcoffset().total_seconds() == 0
    assert got.timestamp == event.timestamp

    # Reinitialize the repository on the same database file.
    service2 = AuditService(temp_db)
    service2.initialize()
    got2 = service2.get(event.event_id)
    assert got2 is not None
    assert got2.timestamp.tzinfo is not None
    assert got2.timestamp.utcoffset().total_seconds() == 0
    assert got2.timestamp == event.timestamp
    assert got2.event_id == event.event_id
    assert got2.correlation_id == event.correlation_id
