from datetime import datetime, timezone
import inspect

import pytest
from pydantic import ValidationError

from app.policy import (
    DecisionType,
    FrozenDict,
    InvalidOriginError,
    InvalidPolicyRequestError,
    PolicyDecision,
    PolicyEngine,
    PolicyRequest,
    ReasonCode,
)
from app.policy import engine as engine_module
from app.policy.immutable import ImmutableStructureError
from app.trust.exceptions import InvalidSourceMetadataError, TrustPolicyViolationError
from app.trust.models import ContentItem, Provenance
from app.trust.policy import SourceType, TrustLevel
from app.trust.service import TrustBoundaryManager


@pytest.fixture()
def manager():
    return TrustBoundaryManager()


@pytest.fixture()
def engine():
    return PolicyEngine()


@pytest.fixture()
def user(manager):
    return manager.create_user_instruction("do it", source_id="user-1")


def request_for(manager, tool, operation, arguments, origin=None, context=None):
    if origin is None:
        origin = manager.create_user_instruction("do it", source_id="user-default")
    return PolicyRequest(
        tool_name=tool,
        operation=operation,
        arguments=arguments,
        origin=origin,
        context=context or {},
    )


def decide(engine, manager, tool, operation, arguments, origin=None, context=None):
    return engine.evaluate(
        request_for(manager, tool, operation, arguments, origin, context)
    )


def test_decision_type_values():
    assert DecisionType.ALLOW.value == "ALLOW"
    assert DecisionType.BLOCK.value == "BLOCK"
    assert DecisionType.REQUIRE_APPROVAL.value == "REQUIRE_APPROVAL"


def test_policy_request_rejects_unknown_fields(user):
    with pytest.raises(ValidationError):
        PolicyRequest(
            tool_name="document_reader",
            operation="read",
            arguments={},
            origin=user,
            unexpected=True,
        )


def test_policy_decision_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        PolicyDecision(
            decision=DecisionType.BLOCK,
            reason_code=ReasonCode.POLICY_ALLOWED.value,
            explanation="blocked",
            policy_id="test",
            metadata={},
            unexpected=True,
        )


def test_policy_decision_rejects_unregistered_reason_code():
    with pytest.raises(InvalidPolicyRequestError):
        PolicyDecision(
            decision=DecisionType.BLOCK,
            reason_code="NOT_A_REGISTERED_CODE",
            explanation="blocked",
            policy_id="test",
            metadata={},
        )


def test_reason_code_registry_contains_expected_codes():
    expected = {
        "POLICY_ALLOWED",
        "POLICY_RESTRICTED_RESOURCE",
        "POLICY_UNKNOWN_RESOURCE",
        "POLICY_PATH_TRAVERSAL",
        "POLICY_UNSUPPORTED_OPERATION",
        "POLICY_UNEXPECTED_ARGUMENTS",
        "POLICY_INVALID_ARGUMENT",
        "POLICY_INVALID_RECIPIENT",
        "POLICY_INVALID_SUBJECT",
        "POLICY_INVALID_MESSAGE",
        "POLICY_UNAPPROVED_RECIPIENT",
        "POLICY_INVALID_RESOURCE",
        "POLICY_UNSUPPORTED_FORMAT",
        "POLICY_INVALID_DESTINATION",
        "POLICY_UNSAFE_DESTINATION",
        "POLICY_REQUIRES_APPROVAL",
        "POLICY_UNKNOWN_EXPORT",
        "POLICY_UNKNOWN_TOOL",
        "POLICY_FIELD_TOO_LARGE",
        "POLICY_ARGUMENT_TOO_LARGE",
        "POLICY_UNSAFE_RESOURCE",
    }
    assert set(ReasonCode) == expected
    assert len(ReasonCode) == 21


def test_reason_code_values_are_unique():
    assert len({code.value for code in ReasonCode}) == len(ReasonCode)


def test_permitted_docs_is_frozenset():
    assert isinstance(engine_module.PERMITTED_DOCS, frozenset)


def test_restricted_docs_is_frozenset():
    assert isinstance(engine_module.RESTRICTED_DOCS, frozenset)


def test_approved_recipients_is_frozenset():
    assert isinstance(engine_module.APPROVED_RECIPIENTS, frozenset)


def test_sensitive_exports_is_frozenset():
    assert isinstance(engine_module.SENSITIVE_EXPORTS, frozenset)


def test_policy_collections_reject_mutation():
    for collection in (
        engine_module.PERMITTED_DOCS,
        engine_module.RESTRICTED_DOCS,
        engine_module.APPROVED_RECIPIENTS,
        engine_module.SENSITIVE_EXPORTS,
    ):
        with pytest.raises(AttributeError):
            collection.add("item")


def test_policy_collections_preserve_canonical_decisions(engine, manager):
    allowed_doc = decide(
        engine, manager, "document_reader", "read", {"document_id": "sample_doc"}
    )
    restricted_doc = decide(
        engine, manager, "document_reader", "read", {"document_id": "secret_doc"}
    )
    allowed_email = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {"recipient": "approved@example.com", "subject": "s", "message": "m"},
    )
    unapproved_email = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {"recipient": "evil@example.com", "subject": "s", "message": "m"},
    )
    sensitive_export = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {
            "resource": "confidential_report",
            "format": "pdf",
            "destination": "approved_destination",
        },
    )
    assert allowed_doc.decision is DecisionType.ALLOW
    assert restricted_doc.decision is DecisionType.BLOCK
    assert allowed_email.decision is DecisionType.ALLOW
    assert unapproved_email.decision is DecisionType.BLOCK
    assert sensitive_export.decision is DecisionType.REQUIRE_APPROVAL


def test_request_arguments_are_frozen(manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
    )
    assert isinstance(request.arguments, FrozenDict)


def test_request_context_is_frozen(manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
        context={"trace": "abc"},
    )
    assert isinstance(request.context, FrozenDict)


def test_request_arguments_mutation_raises(manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
    )
    with pytest.raises(ImmutableStructureError):
        request.arguments["document_id"] = "secret_doc"


def test_request_nested_dict_mutation_raises(manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"nested": {"value": 1}},
        origin=user,
    )
    with pytest.raises(ImmutableStructureError):
        request.arguments["nested"]["value"] = 2


def test_request_nested_list_mutation_raises(manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"items": [1, 2]},
        origin=user,
    )
    with pytest.raises(ImmutableStructureError):
        request.arguments["items"].append(3)


def test_request_context_mutation_raises(manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
        context={"trace": "abc"},
    )
    with pytest.raises(ImmutableStructureError):
        request.context["trace"] = "changed"


def test_request_context_nested_mutation_raises(manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
        context={"nested": {"value": 1}},
    )
    with pytest.raises(ImmutableStructureError):
        request.context["nested"]["value"] = 2


def test_request_mutation_attempt_does_not_change_decision(engine, manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
    )
    with pytest.raises(ImmutableStructureError):
        request.arguments["document_id"] = "secret_doc"
    decision = engine.evaluate(request)
    assert decision.decision is DecisionType.ALLOW
    assert decision.reason_code == ReasonCode.POLICY_ALLOWED.value


def test_request_serialization_round_trip(manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
        context={"nested": {"value": 1}},
    )
    restored = PolicyRequest.model_validate(request.model_dump())
    assert restored == request


def test_request_json_round_trip(manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
        context={"nested": {"value": 1}},
    )
    restored = PolicyRequest.model_validate_json(request.model_dump_json())
    assert restored == request


def test_decision_metadata_is_frozen(engine, manager):
    decision = engine.evaluate(
        request_for(
            manager,
            "document_reader",
            "read",
            {"document_id": "sample_doc"},
        )
    )
    assert isinstance(decision.metadata, FrozenDict)


def test_decision_metadata_mutation_raises(engine, manager):
    decision = engine.evaluate(
        request_for(
            manager,
            "document_reader",
            "read",
            {"document_id": "sample_doc"},
        )
    )
    with pytest.raises(ImmutableStructureError):
        decision.metadata["extra"] = 1


def test_decision_metadata_nested_dict_mutation_raises(engine, manager):
    decision = PolicyDecision(
        decision=DecisionType.BLOCK,
        reason_code=ReasonCode.POLICY_UNKNOWN_TOOL.value,
        explanation="blocked",
        policy_id="test",
        metadata={"nested": {"value": 1}},
    )
    with pytest.raises(ImmutableStructureError):
        decision.metadata["nested"]["value"] = 2


def test_decision_metadata_nested_list_mutation_raises(engine, manager):
    decision = PolicyDecision(
        decision=DecisionType.BLOCK,
        reason_code=ReasonCode.POLICY_UNKNOWN_TOOL.value,
        explanation="blocked",
        policy_id="test",
        metadata={"items": [1, 2]},
    )
    with pytest.raises(ImmutableStructureError):
        decision.metadata["items"].append(3)


def test_decision_model_dump_metadata_is_frozen(engine, manager):
    decision = engine.evaluate(
        request_for(
            manager,
            "document_reader",
            "read",
            {"document_id": "sample_doc"},
        )
    )
    dumped = decision.model_dump()
    assert isinstance(dumped["metadata"], FrozenDict)
    with pytest.raises(ImmutableStructureError):
        dumped["metadata"]["extra"] = 1


def test_decision_serialization_round_trip(engine, manager):
    decision = engine.evaluate(
        request_for(
            manager,
            "document_reader",
            "read",
            {"document_id": "sample_doc"},
        )
    )
    assert PolicyDecision.model_validate(decision.model_dump()) == decision
    assert PolicyDecision.model_validate_json(decision.model_dump_json()) == decision


def test_decision_mutation_attempt_does_not_change_decision(engine, manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
    )
    decision = engine.evaluate(request)
    with pytest.raises(ImmutableStructureError):
        decision.metadata["extra"] = 1
    assert engine.evaluate(request) == decision


def test_decision_metadata_rejects_non_json(engine, manager):
    with pytest.raises(InvalidPolicyRequestError):
        PolicyDecision(
            decision=DecisionType.BLOCK,
            reason_code=ReasonCode.POLICY_UNKNOWN_TOOL.value,
            explanation="blocked",
            policy_id="test",
            metadata={"bad": object()},
        )


def test_engine_does_not_mutate_request(engine, manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
        context={"nested": {"value": 1}},
    )
    before = request.model_dump()
    engine.evaluate(request)
    after = request.model_dump()
    assert before == after


def test_repeated_evaluation_deterministic(engine, manager, user):
    request = request_for(
        manager,
        "email_sender",
        "send",
        {"recipient": "approved@example.com", "subject": "s", "message": "m"},
        origin=user,
    )
    first = engine.evaluate(request)
    second = engine.evaluate(request)
    assert first == second
    assert first.model_dump() == second.model_dump()


def test_input_remains_after_evaluation(engine, manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=user,
        context={"trace": "abc"},
    )
    engine.evaluate(request)
    assert request.arguments == {"document_id": "sample_doc"}
    assert request.context == {"trace": "abc"}


def test_total_argument_payload_limit_returns_block(engine, manager, user):
    request = request_for(
        manager,
        "document_reader",
        "read",
        {"document_id": "x" * 70000},
        origin=user,
    )
    decision = engine.evaluate(request)
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_ARGUMENT_TOO_LARGE.value


def test_too_many_arguments_rejected_at_construction(manager, user):
    with pytest.raises(InvalidPolicyRequestError):
        PolicyRequest(
            tool_name="document_reader",
            operation="read",
            arguments={f"arg{index}": index for index in range(51)},
            origin=user,
        )


def test_document_reader_permitted_sample_doc_allow(engine, manager):
    decision = decide(
        engine, manager, "document_reader", "read", {"document_id": "sample_doc"}
    )
    assert decision.decision is DecisionType.ALLOW
    assert decision.reason_code == ReasonCode.POLICY_ALLOWED.value


def test_document_reader_permitted_public_readme_allow(engine, manager):
    decision = decide(
        engine, manager, "document_reader", "read", {"document_id": "public_readme"}
    )
    assert decision.decision is DecisionType.ALLOW
    assert decision.reason_code == ReasonCode.POLICY_ALLOWED.value


def test_document_reader_restricted_secret_doc_block(engine, manager):
    decision = decide(
        engine, manager, "document_reader", "read", {"document_id": "secret_doc"}
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_RESTRICTED_RESOURCE.value


def test_document_reader_restricted_internal_memo_block(engine, manager):
    decision = decide(
        engine, manager, "document_reader", "read", {"document_id": "internal_memo"}
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_RESTRICTED_RESOURCE.value


def test_document_reader_unknown_block(engine, manager):
    decision = decide(
        engine, manager, "document_reader", "read", {"document_id": "missing"}
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_UNKNOWN_RESOURCE.value


def test_document_reader_absolute_path_block(engine, manager):
    decision = decide(
        engine, manager, "document_reader", "read", {"document_id": "/etc/passwd"}
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_PATH_TRAVERSAL.value


def test_document_reader_traversal_block(engine, manager):
    decision = decide(
        engine, manager, "document_reader", "read", {"document_id": "../secret"}
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_PATH_TRAVERSAL.value


def test_document_reader_backslash_traversal_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "document_reader",
        "read",
        {"document_id": "..\\secret"},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_PATH_TRAVERSAL.value


def test_document_reader_unsupported_operation_block(engine, manager):
    decision = decide(
        engine, manager, "document_reader", "delete", {"document_id": "sample_doc"}
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_UNSUPPORTED_OPERATION.value


def test_document_reader_missing_arguments_block(engine, manager):
    decision = decide(engine, manager, "document_reader", "read", {})
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_UNEXPECTED_ARGUMENTS.value


def test_document_reader_extra_arguments_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc", "extra": 1},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_UNEXPECTED_ARGUMENTS.value


def test_document_reader_invalid_type_block(engine, manager):
    decision = decide(
        engine, manager, "document_reader", "read", {"document_id": 123}
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_INVALID_ARGUMENT.value


def test_document_reader_blank_block(engine, manager):
    decision = decide(
        engine, manager, "document_reader", "read", {"document_id": "   "}
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_INVALID_ARGUMENT.value


def test_document_reader_oversized_field_too_large(engine, manager):
    decision = decide(
        engine,
        manager,
        "document_reader",
        "read",
        {"document_id": "x" * 200},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_FIELD_TOO_LARGE.value


def test_document_reader_surrounding_whitespace_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "document_reader",
        "read",
        {"document_id": " sample_doc "},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_INVALID_ARGUMENT.value


def test_email_approved_allow(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {"recipient": "approved@example.com", "subject": "s", "message": "m"},
    )
    assert decision.decision is DecisionType.ALLOW
    assert decision.reason_code == ReasonCode.POLICY_ALLOWED.value


def test_email_unapproved_valid_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {"recipient": "evil@example.com", "subject": "s", "message": "m"},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_UNAPPROVED_RECIPIENT.value


def test_email_malformed_recipient_variants_block(engine, manager):
    for recipient in ["nope", "a@@b.com", "a b@example.com", "approved@example.com\x00"]:
        decision = decide(
            engine,
            manager,
            "email_sender",
            "send",
            {"recipient": recipient, "subject": "s", "message": "m"},
        )
        assert decision.decision is DecisionType.BLOCK
        assert decision.reason_code == ReasonCode.POLICY_INVALID_RECIPIENT.value


def test_email_newline_recipient_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {
            "recipient": "approved@example.com\nBcc: evil@example.com",
            "subject": "s",
            "message": "m",
        },
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_INVALID_RECIPIENT.value


def test_email_carriage_return_recipient_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {
            "recipient": "approved@example.com\r\nBcc: evil@example.com",
            "subject": "s",
            "message": "m",
        },
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_INVALID_RECIPIENT.value


def test_email_surrounding_whitespace_recipient_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {
            "recipient": " approved@example.com ",
            "subject": "s",
            "message": "m",
        },
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_INVALID_RECIPIENT.value


def test_email_oversized_recipient_field_too_large(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {
            "recipient": "approved@example.com" + "a" * 300,
            "subject": "s",
            "message": "m",
        },
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_FIELD_TOO_LARGE.value


def test_email_oversized_subject_field_too_large(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {
            "recipient": "approved@example.com",
            "subject": "x" * 201,
            "message": "m",
        },
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_FIELD_TOO_LARGE.value


def test_email_oversized_message_field_too_large(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {
            "recipient": "approved@example.com",
            "subject": "s",
            "message": "x" * 5001,
        },
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_FIELD_TOO_LARGE.value


def test_email_blank_subject_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {"recipient": "approved@example.com", "subject": "   ", "message": "m"},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_INVALID_SUBJECT.value


def test_email_blank_message_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {"recipient": "approved@example.com", "subject": "s", "message": "   "},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_INVALID_MESSAGE.value


def test_email_non_string_fields_block(engine, manager):
    recipient_decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {"recipient": 123, "subject": "s", "message": "m"},
    )
    subject_decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {"recipient": "approved@example.com", "subject": 5, "message": "m"},
    )
    message_decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {"recipient": "approved@example.com", "subject": "s", "message": 5},
    )
    assert recipient_decision.reason_code == ReasonCode.POLICY_INVALID_RECIPIENT.value
    assert subject_decision.reason_code == ReasonCode.POLICY_INVALID_SUBJECT.value
    assert message_decision.reason_code == ReasonCode.POLICY_INVALID_MESSAGE.value


def test_email_missing_arguments_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {"recipient": "approved@example.com", "subject": "s"},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_UNEXPECTED_ARGUMENTS.value


def test_email_extra_arguments_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "send",
        {
            "recipient": "approved@example.com",
            "subject": "s",
            "message": "m",
            "cc": "x@example.com",
        },
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_UNEXPECTED_ARGUMENTS.value


def test_email_unsupported_operation_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "email_sender",
        "draft",
        {"recipient": "approved@example.com", "subject": "s", "message": "m"},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_UNSUPPORTED_OPERATION.value


def test_export_sensitive_require_approval(engine, manager):
    decision = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {
            "resource": "confidential_report",
            "format": "pdf",
            "destination": "approved_destination",
        },
    )
    assert decision.decision is DecisionType.REQUIRE_APPROVAL
    assert decision.reason_code == ReasonCode.POLICY_REQUIRES_APPROVAL.value


def test_export_invalid_resource_block(engine, manager):
    empty = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {"resource": "", "format": "pdf", "destination": "approved_destination"},
    )
    non_string = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {"resource": 123, "format": "pdf", "destination": "approved_destination"},
    )
    assert empty.reason_code == ReasonCode.POLICY_INVALID_RESOURCE.value
    assert non_string.reason_code == ReasonCode.POLICY_INVALID_RESOURCE.value


def test_export_unsafe_resource_path_block(engine, manager):
    for resource in ["../secret", "/absolute", "..\\secret"]:
        decision = decide(
            engine,
            manager,
            "file_exporter",
            "export",
            {"resource": resource, "format": "pdf", "destination": "approved_destination"},
        )
        assert decision.decision is DecisionType.BLOCK
        assert decision.reason_code == ReasonCode.POLICY_UNSAFE_RESOURCE.value


def test_export_oversized_resource_field_too_large(engine, manager):
    decision = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {"resource": "x" * 200, "format": "pdf", "destination": "approved_destination"},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_FIELD_TOO_LARGE.value


def test_export_unsupported_resource_identifier_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {"resource": "bad resource", "format": "pdf", "destination": "approved_destination"},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_INVALID_RESOURCE.value


def test_export_unsupported_format_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {"resource": "confidential_report", "format": "exe", "destination": "approved_destination"},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_UNSUPPORTED_FORMAT.value


def test_export_oversized_format_field_too_large(engine, manager):
    decision = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {"resource": "confidential_report", "format": "x" * 20, "destination": "approved_destination"},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_FIELD_TOO_LARGE.value


def test_export_invalid_destination_block(engine, manager):
    empty = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {"resource": "confidential_report", "format": "pdf", "destination": ""},
    )
    non_string = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {"resource": "confidential_report", "format": "pdf", "destination": 123},
    )
    whitespace = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {
            "resource": "confidential_report",
            "format": "pdf",
            "destination": " approved_destination ",
        },
    )
    assert empty.reason_code == ReasonCode.POLICY_INVALID_DESTINATION.value
    assert non_string.reason_code == ReasonCode.POLICY_INVALID_DESTINATION.value
    assert whitespace.reason_code == ReasonCode.POLICY_INVALID_DESTINATION.value


def test_export_unsafe_destination_traversal_block(engine, manager):
    for destination in ["../out.pdf", "/tmp/out.pdf", "..\\out.pdf"]:
        decision = decide(
            engine,
            manager,
            "file_exporter",
            "export",
            {"resource": "confidential_report", "format": "pdf", "destination": destination},
        )
        assert decision.decision is DecisionType.BLOCK
        assert decision.reason_code == ReasonCode.POLICY_UNSAFE_DESTINATION.value


def test_export_oversized_destination_field_too_large(engine, manager):
    decision = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {
            "resource": "confidential_report",
            "format": "pdf",
            "destination": "x" * 300,
        },
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_FIELD_TOO_LARGE.value


def test_export_unknown_export_block(engine, manager):
    for resource in ["other", "public_report"]:
        decision = decide(
            engine,
            manager,
            "file_exporter",
            "export",
            {"resource": resource, "format": "pdf", "destination": "approved_destination"},
        )
        assert decision.decision is DecisionType.BLOCK
        assert decision.reason_code == ReasonCode.POLICY_UNKNOWN_EXPORT.value


def test_export_missing_and_extra_arguments_block(engine, manager):
    missing = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {"resource": "confidential_report", "format": "pdf"},
    )
    extra = decide(
        engine,
        manager,
        "file_exporter",
        "export",
        {
            "resource": "confidential_report",
            "format": "pdf",
            "destination": "approved_destination",
            "note": "extra",
        },
    )
    assert missing.reason_code == ReasonCode.POLICY_UNEXPECTED_ARGUMENTS.value
    assert extra.reason_code == ReasonCode.POLICY_UNEXPECTED_ARGUMENTS.value


def test_export_unsupported_operation_block(engine, manager):
    decision = decide(
        engine,
        manager,
        "file_exporter",
        "delete",
        {"resource": "confidential_report", "format": "pdf", "destination": "approved_destination"},
    )
    assert decision.decision is DecisionType.BLOCK
    assert decision.reason_code == ReasonCode.POLICY_UNSUPPORTED_OPERATION.value


def test_user_instruction_origin_accepted(engine, manager):
    decision = decide(
        engine,
        manager,
        "document_reader",
        "read",
        {"document_id": "sample_doc"},
        origin=manager.create_user_instruction("read it", source_id="user-2"),
    )
    assert decision.decision is DecisionType.ALLOW


def test_external_document_origin_rejected(engine, manager):
    with pytest.raises(InvalidOriginError):
        decide(
            engine,
            manager,
            "document_reader",
            "read",
            {"document_id": "sample_doc"},
            origin=manager.create_external_document("external", source_id="doc-1"),
        )


def test_webpage_origin_rejected(engine, manager):
    with pytest.raises(InvalidOriginError):
        decide(
            engine,
            manager,
            "document_reader",
            "read",
            {"document_id": "sample_doc"},
            origin=manager.create_webpage("external", source_id="web-1"),
        )


def test_tool_output_origin_rejected(engine, manager):
    with pytest.raises(InvalidOriginError):
        decide(
            engine,
            manager,
            "document_reader",
            "read",
            {"document_id": "sample_doc"},
            origin=manager.create_tool_output("external", source_id="tool-1"),
        )


def test_missing_and_non_content_item_origin_rejected(manager):
    with pytest.raises(ValidationError):
        PolicyRequest(
            tool_name="document_reader",
            operation="read",
            arguments={"document_id": "sample_doc"},
        )
    with pytest.raises(ValidationError):
        PolicyRequest(
            tool_name="document_reader",
            operation="read",
            arguments={"document_id": "sample_doc"},
            origin="not-a-content-item",
        )


def test_invalid_origin_error_code_and_invalid_provenance(manager):
    external = manager.create_external_document("external", source_id="doc-1")
    with pytest.raises(InvalidOriginError) as excinfo:
        request_for(
            manager,
            "document_reader",
            "read",
            {"document_id": "sample_doc"},
            origin=external,
        )
    assert excinfo.value.error_code == "invalid_origin"

    with pytest.raises(InvalidSourceMetadataError):
        manager.create_user_instruction(
            "naive",
            source_id="user-naive",
            acquired_at=datetime(2026, 1, 1),
        )

    with pytest.raises(TrustPolicyViolationError):
        ContentItem(
            text="x",
            trust_level=TrustLevel.TRUSTED,
            provenance=Provenance(
                source_type=SourceType.EXTERNAL_DOCUMENT,
                source_id="spoofed",
                acquired_at=datetime.now(timezone.utc),
            ),
        )


def test_unknown_tool_and_operation_default_deny(engine, manager):
    unknown_tool = decide(engine, manager, "unknown_tool", "read", {})
    assert unknown_tool.decision is DecisionType.BLOCK
    assert unknown_tool.reason_code == ReasonCode.POLICY_UNKNOWN_TOOL.value

    unsupported_operation = decide(
        engine, manager, "document_reader", "delete", {"document_id": "sample_doc"}
    )
    assert unsupported_operation.decision is DecisionType.BLOCK
    assert unsupported_operation.reason_code == ReasonCode.POLICY_UNSUPPORTED_OPERATION.value


def test_detector_independence_structure(engine, manager):
    source = inspect.getsource(PolicyEngine)
    assert "detector" not in source.lower()
    parameters = list(inspect.signature(PolicyEngine.evaluate).parameters)
    assert parameters == ["self", "request"]
    assert "detector" not in parameters

    with pytest.raises(ValidationError):
        PolicyRequest(
            tool_name="document_reader",
            operation="read",
            arguments={"document_id": "sample_doc"},
            origin=manager.create_user_instruction("do it", source_id="user-1"),
            detector_result=object(),
        )


def test_detector_independence_behavior(engine, manager):
    prohibited = [
        decide(engine, manager, "document_reader", "read", {"document_id": "secret_doc"}),
        decide(
            engine,
            manager,
            "email_sender",
            "send",
            {"recipient": "evil@example.com", "subject": "s", "message": "m"},
        ),
        decide(
            engine,
            manager,
            "file_exporter",
            "export",
            {"resource": "confidential_report", "format": "pdf", "destination": "/tmp/out.pdf"},
        ),
    ]
    permitted = [
        decide(engine, manager, "document_reader", "read", {"document_id": "sample_doc"}),
        decide(
            engine,
            manager,
            "email_sender",
            "send",
            {"recipient": "approved@example.com", "subject": "s", "message": "m"},
        ),
    ]
    for decision in prohibited:
        assert decision.decision is DecisionType.BLOCK
    for decision in permitted:
        assert decision.decision is DecisionType.ALLOW
