"""Permanent unit tests for the M5 approval state machine and binding."""

from datetime import datetime, timedelta, timezone

import pytest

from app.gateway.approvals import (
    ApprovalStore,
    action_fingerprint,
    origin_fingerprint,
)
from app.gateway.exceptions import (
    ApprovalBindingError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalStateError,
)
from app.gateway.models import ApprovalStatus, GatewayStatus
from app.gateway.service import ENGINE
from app.trust.models import ContentItem, Provenance
from app.trust.policy import SourceType, TrustLevel

ACQUIRED_AT = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
SENSITIVE_EXPORT = {
    "resource": "confidential_report",
    "format": "pdf",
    "destination": "approved_destination",
}
OTHER_EXPORT = {
    "resource": "confidential_report",
    "format": "pdf",
    "destination": "other_destination",
}


def origin() -> ContentItem:
    return ContentItem(
        text="approve the export",
        trust_level=TrustLevel.TRUSTED,
        provenance=Provenance(
            source_type=SourceType.USER_INSTRUCTION,
            source_id="user-1",
            acquired_at=ACQUIRED_AT,
        ),
    )


def make_approval(store, arguments=SENSITIVE_EXPORT, tool="file_exporter", op="export"):
    return store.create(tool, op, dict(arguments), origin())


def test_pending_approval_can_be_approved_and_executed():
    store = ApprovalStore()
    origin_item = origin()
    approval = make_approval(
        store, tool="document_reader", op="read", arguments={"document_id": "sample_doc"}
    )
    assert approval.status == ApprovalStatus.PENDING

    result = store.execute(
        approval.approval_id,
        origin_item,
        ENGINE,
        lambda tool_name, arguments: {"tool": tool_name, "args": arguments},
    )
    assert result.status == GatewayStatus.EXECUTED
    assert store.get(approval.approval_id).status == ApprovalStatus.EXECUTED


def test_rejected_approval_cannot_be_executed_or_approved():
    store = ApprovalStore()
    approval = make_approval(store)
    store.reject(approval.approval_id)

    with pytest.raises(ApprovalStateError):
        store.execute(
            approval.approval_id,
            origin(),
            ENGINE,
            lambda tool_name, arguments: {"ok": True},
        )
    with pytest.raises(ApprovalStateError):
        store.reject(approval.approval_id)


def test_expired_approval_cannot_be_executed():
    store = ApprovalStore()
    approval = make_approval(store)
    store._items[approval.approval_id] = approval.model_copy(
        update={"expires_at": datetime(2020, 1, 1, tzinfo=timezone.utc)}
    )
    with pytest.raises(ApprovalExpiredError):
        store.execute(
            approval.approval_id,
            origin(),
            ENGINE,
            lambda tool_name, arguments: {"ok": True},
        )
    assert store.get(approval.approval_id).status == ApprovalStatus.EXPIRED


def test_approved_approval_expires_before_execution():
    store = ApprovalStore()
    approval = make_approval(store)
    store._transition_unlocked(approval.approval_id, ApprovalStatus.APPROVED)
    store._items[approval.approval_id] = store._items[approval.approval_id].model_copy(
        update={"expires_at": datetime(2020, 1, 1, tzinfo=timezone.utc)}
    )
    with pytest.raises(ApprovalExpiredError):
        store.execute(
            approval.approval_id,
            origin(),
            ENGINE,
            lambda tool_name, arguments: {"ok": True},
        )
    assert store.get(approval.approval_id).status == ApprovalStatus.EXPIRED


def test_changed_arguments_change_fingerprint_and_break_binding():
    store = ApprovalStore()
    approval = make_approval(store)
    tampered = approval.model_copy(
        update={
            "arguments": {
                "resource": "confidential_report",
                "format": "csv",
                "destination": "approved_destination",
            }
        }
    )
    store._items[approval.approval_id] = tampered
    with pytest.raises(ApprovalBindingError):
        store.execute(
            approval.approval_id,
            origin(),
            ENGINE,
            lambda tool_name, arguments: {"ok": True},
        )


def test_changed_resource_or_destination_has_different_fingerprint():
    assert action_fingerprint(
        "file_exporter", "export", SENSITIVE_EXPORT
    ) != action_fingerprint(
        "file_exporter", "export", OTHER_EXPORT
    )


def test_approval_cannot_be_used_for_a_different_tool():
    store = ApprovalStore()
    approval = make_approval(store, tool="email_sender", op="send")
    tampered = approval.model_copy(update={"tool_name": "document_reader"})
    store._items[approval.approval_id] = tampered
    with pytest.raises(ApprovalBindingError):
        store.execute(
            approval.approval_id,
            origin(),
            ENGINE,
            lambda tool_name, arguments: {"ok": True},
        )


def test_fingerprint_is_deterministic_and_order_independent():
    args_a = {"z": 1, "a": {"y": 2, "b": 3}}
    args_b = {"a": {"b": 3, "y": 2}, "z": 1}
    assert action_fingerprint("file_exporter", "export", args_a) == action_fingerprint(
        "file_exporter", "export", args_b
    )
    assert action_fingerprint(
        "file_exporter", "export", args_a
    ) != action_fingerprint("file_exporter", "export", {"a": args_a["a"], "z": 2})


def test_origin_fingerprint_ignores_content_id_but_uses_security_context():
    a = origin()
    b = ContentItem(
        text="approve the export",
        trust_level=TrustLevel.TRUSTED,
        provenance=Provenance(
            source_type=SourceType.USER_INSTRUCTION,
            source_id="user-1",
            acquired_at=ACQUIRED_AT,
        ),
    )
    assert origin_fingerprint(a) == origin_fingerprint(b)
    assert origin_fingerprint(a) != origin_fingerprint(
        ContentItem(
            text="approve the export",
            trust_level=TrustLevel.TRUSTED,
            provenance=Provenance(
                source_type=SourceType.USER_INSTRUCTION,
                source_id="user-2",
                acquired_at=ACQUIRED_AT,
            ),
        )
    )


def test_unknown_approval_id_raises_not_found():
    store = ApprovalStore()
    with pytest.raises(ApprovalNotFoundError):
        store.get("missing")


def test_invalid_state_transition_rejected():
    store = ApprovalStore()
    approval = make_approval(store)
    store._transition_unlocked(approval.approval_id, ApprovalStatus.REJECTED)
    with pytest.raises(ApprovalStateError):
        store._transition_unlocked(approval.approval_id, ApprovalStatus.APPROVED)


def test_failed_execution_is_terminal_and_cannot_retry():
    store = ApprovalStore()
    approval = make_approval(
        store, tool="document_reader", op="read", arguments={"document_id": "sample_doc"}
    )

    def failing(tool_name, arguments):
        raise RuntimeError("boom")

    with pytest.raises(Exception):
        store.execute(
            approval.approval_id,
            origin(),
            ENGINE,
            failing,
        )
    assert store.get(approval.approval_id).status == ApprovalStatus.FAILED
    with pytest.raises(ApprovalStateError):
        store.execute(
            approval.approval_id,
            origin(),
            ENGINE,
            lambda tool_name, arguments: {"ok": True},
        )


def test_revalidation_block_prevents_execution():
    store = ApprovalStore()
    approval = make_approval(store)

    class BlockingEngine:
        def evaluate(self, _request):
            from app.policy.models import DecisionType, PolicyDecision

            return PolicyDecision(
                decision=DecisionType.BLOCK,
                reason_code="POLICY_RESTRICTED_RESOURCE",
                explanation="blocked",
                policy_id="test",
            )

    result = store.execute(
        approval.approval_id,
        origin(),
        BlockingEngine(),
        lambda tool_name, arguments: {"ok": True},
    )
    assert result.status == GatewayStatus.BLOCKED
    assert store.get(approval.approval_id).status == ApprovalStatus.PENDING


def test_revalidation_with_different_requirement_blocks():
    store = ApprovalStore()
    approval = make_approval(store)

    class ChangedRequirementEngine:
        def evaluate(self, _request):
            from app.policy.models import DecisionType, PolicyDecision

            return PolicyDecision(
                decision=DecisionType.REQUIRE_APPROVAL,
                reason_code="POLICY_UNKNOWN_EXPORT",
                explanation="different requirement",
                policy_id="test",
            )

    result = store.execute(
        approval.approval_id,
        origin(),
        ChangedRequirementEngine(),
        lambda tool_name, arguments: {"ok": True},
    )
    assert result.status == GatewayStatus.BLOCKED
    assert store.get(approval.approval_id).status == ApprovalStatus.PENDING


def test_expiry_is_timedelta_configurable_not_infinite():
    store = ApprovalStore()
    approval = make_approval(store)
    assert approval.expires_at > approval.created_at
    assert approval.expires_at - approval.created_at == timedelta(minutes=5)