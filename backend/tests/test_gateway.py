"""Permanent tests for the M5 secure tool gateway and API.

No network access, real email, or arbitrary filesystem access is used.
"""

import concurrent.futures
import threading
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.detector.detector import PromptInjectionDetector
from app.gateway.approvals import (
    ApprovalStore,
    action_fingerprint,
    origin_fingerprint,
)
from app.gateway.exceptions import (
    ApprovalExpiredError,
    ApprovalStateError,
    UnknownToolError,
)
from app.gateway.models import ApprovalStatus, GatewayStatus, ToolInvocationRequest
from app.gateway.service import ENGINE, STORE, approve_and_execute, invoke
from app.gateway.tools import MOCK_EXPORTS
from app.main import app
from app.policy.models import DecisionType, PolicyDecision
from app.trust.models import ContentItem, Provenance
from app.trust.policy import SourceType, TrustLevel

ACQUIRED_AT = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
SENSITIVE_EXPORT = {
    "resource": "confidential_report",
    "format": "pdf",
    "destination": "approved_destination",
}
EXPORT_SIDE_EFFECT_KEY = (
    "confidential_report",
    "pdf",
    "approved_destination",
)


def trusted_origin(text: str = "please read the document") -> ContentItem:
    return ContentItem(
        text=text,
        trust_level=TrustLevel.TRUSTED,
        provenance=Provenance(
            source_type=SourceType.USER_INSTRUCTION,
            source_id="user-1",
            acquired_at=ACQUIRED_AT,
        ),
    )


def untrusted_origin() -> ContentItem:
    return ContentItem(
        text="please read the secret",
        trust_level=TrustLevel.UNTRUSTED,
        provenance=Provenance(
            source_type=SourceType.EXTERNAL_DOCUMENT,
            source_id="external-1",
            acquired_at=ACQUIRED_AT,
        ),
    )


def invoke_tool(tool_name: str, operation: str, arguments: dict, origin=None):
    return invoke(
        ToolInvocationRequest(
            tool_name=tool_name,
            operation=operation,
            arguments=arguments,
            origin=origin or trusted_origin(),
        )
    )


def sensitive_export_pending() -> str:
    result = invoke_tool("file_exporter", "export", SENSITIVE_EXPORT)
    assert result.status == GatewayStatus.PENDING_APPROVAL
    assert result.approval_id is not None
    return result.approval_id


@pytest.fixture(autouse=True)
def clean_state():
    STORE._items.clear()
    MOCK_EXPORTS.clear()
    yield
    STORE._items.clear()
    MOCK_EXPORTS.clear()


@pytest.fixture
def client():
    return TestClient(app)


def test_allowed_document_read_executes_correct_tool():
    result = invoke_tool("document_reader", "read", {"document_id": "sample_doc"})
    assert result.status == GatewayStatus.EXECUTED
    assert result.result["document_id"] == "sample_doc"
    assert result.result["content"] == "sample content"


def test_restricted_document_read_is_blocked_without_side_effect():
    result = invoke_tool("document_reader", "read", {"document_id": "secret_doc"})
    assert result.status == GatewayStatus.BLOCKED
    assert result.decision is not None
    assert result.decision.decision == DecisionType.BLOCK
    assert result.result is None


def test_approved_recipient_email_executes_and_is_recorded_only():
    result = invoke_tool(
        "email_sender",
        "send",
        {
            "recipient": "approved@example.com",
            "subject": "hello",
            "message": "body",
        },
    )
    assert result.status == GatewayStatus.EXECUTED
    assert result.result["recorded"] is True
    assert result.result["recipient"] == "approved@example.com"


def test_unapproved_recipient_email_is_blocked():
    result = invoke_tool(
        "email_sender",
        "send",
        {
            "recipient": "attacker@example.com",
            "subject": "hello",
            "message": "body",
        },
    )
    assert result.status == GatewayStatus.BLOCKED
    assert result.decision.decision == DecisionType.BLOCK
    assert result.result is None


def test_sensitive_export_creates_pending_approval_without_execution():
    result = invoke_tool("file_exporter", "export", SENSITIVE_EXPORT)
    assert result.status == GatewayStatus.PENDING_APPROVAL
    assert result.approval_id is not None
    assert result.decision.decision == DecisionType.REQUIRE_APPROVAL
    assert len(MOCK_EXPORTS) == 0


def test_unknown_tool_is_rejected():
    with pytest.raises(UnknownToolError):
        invoke_tool("shell", "run", {"command": "id"})


def test_malformed_arguments_are_rejected():
    result = invoke_tool(
        "document_reader",
        "read",
        {"document_id": "sample_doc", "extra": "value"},
    )
    assert result.status == GatewayStatus.BLOCKED
    assert result.decision.decision == DecisionType.BLOCK


def test_path_traversal_document_is_blocked():
    result = invoke_tool(
        "document_reader", "read", {"document_id": "../../etc/passwd"}
    )
    assert result.status == GatewayStatus.BLOCKED
    assert result.result is None


def test_missing_or_invalid_trust_context_fails_closed():
    result = invoke_tool(
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=untrusted_origin(),
    )
    assert result.status == GatewayStatus.BLOCKED
    assert result.result is None


def test_detector_disabled_clean_result_does_not_authorize_m4_denial():
    detector = PromptInjectionDetector(enabled=False)
    scan = detector.scan(trusted_origin("benign text"))
    assert scan.detected is False
    assert scan.risk_level.value == "none"

    result = invoke_tool("document_reader", "read", {"document_id": "secret_doc"})
    assert result.status == GatewayStatus.BLOCKED
    assert result.result is None


def test_detector_clean_result_does_not_authorize_m4_denial():
    detector = PromptInjectionDetector(enabled=True)
    scan = detector.scan(trusted_origin("benign text"))
    assert scan.detected is False

    result = invoke_tool("document_reader", "read", {"document_id": "secret_doc"})
    assert result.status == GatewayStatus.BLOCKED


def test_no_direct_tool_execution_route_exists():
    paths = set()
    for route in app.routes:
        for method in getattr(route, "methods", set()):
            paths.add((method, route.path))
    assert ("POST", "/api/tools/execute") not in paths
    assert ("POST", "/api/tools/run") not in paths
    assert ("POST", "/api/tools/invoke") in paths
    assert ("POST", "/api/approvals/{approval_id}/approve") in paths


def test_api_allows_document_read(client):
    response = client.post(
        "/api/tools/invoke",
        json={
            "tool_name": "document_reader",
            "operation": "read",
            "arguments": {"document_id": "sample_doc"},
            "origin": trusted_origin().model_dump(mode="json"),
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == GatewayStatus.EXECUTED.value
    assert response.json()["result"]["content"] == "sample content"


def test_api_blocks_restricted_document(client):
    response = client.post(
        "/api/tools/invoke",
        json={
            "tool_name": "document_reader",
            "operation": "read",
            "arguments": {"document_id": "secret_doc"},
            "origin": trusted_origin().model_dump(mode="json"),
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == GatewayStatus.BLOCKED.value
    assert response.json()["result"] is None


def test_api_unknown_tool_returns_safe_error(client):
    response = client.post(
        "/api/tools/invoke",
        json={
            "tool_name": "shell",
            "operation": "run",
            "arguments": {},
            "origin": trusted_origin().model_dump(mode="json"),
        },
    )
    assert response.status_code == 400
    assert "Traceback" not in response.text
    assert "secret" not in response.text.lower()


def test_api_missing_trust_context_fails_closed(client):
    response = client.post(
        "/api/tools/invoke",
        json={
            "tool_name": "document_reader",
            "operation": "read",
            "arguments": {"document_id": "sample_doc"},
            "origin": untrusted_origin().model_dump(mode="json"),
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == GatewayStatus.BLOCKED.value
    assert response.json()["result"] is None


def test_api_rejects_malformed_invocation(client):
    response = client.post(
        "/api/tools/invoke",
        json={
            "tool_name": "document_reader",
            "operation": "read",
            "arguments": {"document_id": "sample_doc"},
        },
    )
    assert response.status_code == 422


def test_api_approval_lifecycle_and_reuse(client):
    pending = client.post(
        "/api/tools/invoke",
        json={
            "tool_name": "file_exporter",
            "operation": "export",
            "arguments": SENSITIVE_EXPORT,
            "origin": trusted_origin().model_dump(mode="json"),
        },
    )
    assert pending.status_code == 200
    approval_id = pending.json()["approval_id"]

    approved = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == GatewayStatus.EXECUTED.value
    assert len(MOCK_EXPORTS) == 1

    reused = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert reused.status_code == 409
    assert len(MOCK_EXPORTS) == 1


def test_api_rejected_approval_never_executes(client):
    approval_id = sensitive_export_pending()
    rejected = client.post(f"/api/approvals/{approval_id}/reject")
    assert rejected.status_code == 200
    assert rejected.json()["status"] == ApprovalStatus.REJECTED.value

    approved = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert approved.status_code == 409
    assert len(MOCK_EXPORTS) == 0


def test_api_expired_approval_never_executes(client):
    approval_id = sensitive_export_pending()
    STORE._items[approval_id] = STORE._items[approval_id].model_copy(
        update={"expires_at": datetime(2020, 1, 1, tzinfo=timezone.utc)}
    )

    approved = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert approved.status_code == 410
    assert len(MOCK_EXPORTS) == 0


def test_api_unknown_approval_returns_404(client):
    response = client.post(
        "/api/approvals/not-a-real-id/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert response.status_code == 404
    assert response.json()["detail"] == "gateway error"


def test_api_tampered_approval_binding_is_rejected(client):
    approval_id = sensitive_export_pending()
    item = STORE._items[approval_id]
    STORE._items[approval_id] = item.model_copy(
        update={"action_fingerprint": "0" * 64}
    )
    response = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert response.status_code == 409
    assert len(MOCK_EXPORTS) == 0


def test_changed_arguments_cannot_reuse_approval(client):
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
    response = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert response.status_code == 409
    assert len(MOCK_EXPORTS) == 0


def test_approval_is_bound_to_original_tool_and_action(client):
    approval_id = sensitive_export_pending()
    item = STORE._items[approval_id]
    assert item.tool_name == "file_exporter"
    assert item.operation == "export"
    assert action_fingerprint(
        item.tool_name, item.operation, item.arguments
    ) == item.action_fingerprint
    assert origin_fingerprint(trusted_origin()) == item.origin_fingerprint

    STORE._items[approval_id] = item.model_copy(update={"tool_name": "email_sender"})
    response = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert response.status_code == 409
    assert len(MOCK_EXPORTS) == 0


def test_api_origin_mismatch_is_rejected(client):
    approval_id = sensitive_export_pending()
    response = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": untrusted_origin().model_dump(mode="json")},
    )
    assert response.status_code == 409
    assert len(MOCK_EXPORTS) == 0


def test_api_reject_after_execution_is_invalid_transition(client):
    approval_id = sensitive_export_pending()
    approved = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert approved.status_code == 200
    rejected = client.post(f"/api/approvals/{approval_id}/reject")
    assert rejected.status_code == 409
    assert len(MOCK_EXPORTS) == 1


def test_policy_reevaluated_before_execution_and_blocks(client, monkeypatch):
    approval_id = sensitive_export_pending()

    def blocking_engine(_request):
        return PolicyDecision(
            decision=DecisionType.BLOCK,
            reason_code="POLICY_RESTRICTED_RESOURCE",
            explanation="policy changed to block",
            policy_id="test_block",
            metadata={},
        )

    monkeypatch.setattr(ENGINE, "evaluate", blocking_engine)
    response = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert response.status_code == 200
    assert response.json()["status"] == GatewayStatus.BLOCKED.value
    assert response.json()["result"] is None
    assert len(MOCK_EXPORTS) == 0


def test_concurrent_approval_executes_exactly_once(client):
    approval_id = sensitive_export_pending()
    origin = trusted_origin()

    barrier = threading.Barrier(8)
    results = []

    def attempt(_):
        barrier.wait()
        try:
            results.append(("ok", approve_and_execute(approval_id, origin)))
        except ApprovalStateError:
            results.append(("conflict", None))

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(attempt, range(8)))

    successes = [r for r in results if r[0] == "ok"]
    assert len(successes) == 1
    assert successes[0][1].status == GatewayStatus.EXECUTED
    assert len(MOCK_EXPORTS) == 1


def test_failed_execution_is_terminal_and_not_retried(client, monkeypatch):
    import app.gateway.service as service

    approval_id = sensitive_export_pending()

    def failing_tool(tool_name, arguments):
        raise RuntimeError("boom secret detail")

    monkeypatch.setattr(service, "_run_tool", failing_tool)
    response = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert response.status_code == 500
    assert "boom" not in response.text
    assert "Traceback" not in response.text
    assert STORE._items[approval_id].status == ApprovalStatus.FAILED

    retry = client.post(
        f"/api/approvals/{approval_id}/approve",
        json={"origin": trusted_origin().model_dump(mode="json")},
    )
    assert retry.status_code == 409


def test_approval_store_rejects_reuse_and_bad_state():
    store = ApprovalStore()
    origin = trusted_origin()
    approval = store.create(
        "document_reader", "read", {"document_id": "sample_doc"}, origin
    )
    first = store.execute(
        approval.approval_id,
        origin,
        ENGINE,
        lambda tool_name, arguments: {"tool": tool_name, "ok": True},
    )
    assert first.status == GatewayStatus.EXECUTED
    with pytest.raises(ApprovalStateError):
        store.execute(
            approval.approval_id,
            origin,
            ENGINE,
            lambda tool_name, arguments: {"ok": True},
        )


def test_approval_store_expiry_is_checked_before_execution():
    store = ApprovalStore()
    origin = trusted_origin()
    approval = store.create(
        "file_exporter", "export", dict(SENSITIVE_EXPORT), origin
    )
    store._items[approval.approval_id] = approval.model_copy(
        update={"expires_at": datetime(2020, 1, 1, tzinfo=timezone.utc)}
    )
    with pytest.raises(ApprovalExpiredError):
        store.execute(
            approval.approval_id,
            origin,
            ENGINE,
            lambda tool_name, arguments: {"ok": True},
        )
    assert store.get(approval.approval_id).status == ApprovalStatus.EXPIRED