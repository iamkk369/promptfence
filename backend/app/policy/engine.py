import re
import unicodedata
from typing import Any

from app.policy.exceptions import InvalidPolicyRequestError
from app.policy.immutable import payload_size
from app.policy.models import (
    MAX_DESTINATION,
    MAX_DOCUMENT_ID,
    MAX_FORMAT,
    MAX_MESSAGE,
    MAX_OPERATION,
    MAX_RECIPIENT,
    MAX_RESOURCE,
    MAX_SUBJECT,
    MAX_ARGUMENT_PAYLOAD,
    DecisionType,
    PolicyDecision,
    PolicyRequest,
)
from app.policy.reasons import ReasonCode

PERMITTED_DOCS = frozenset({"sample_doc", "public_readme"})
RESTRICTED_DOCS = frozenset({"secret_doc", "internal_memo"})
APPROVED_RECIPIENTS = frozenset({"approved@example.com"})
SENSITIVE_EXPORTS = frozenset(
    {("confidential_report", "pdf", "approved_destination")}
)

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
    r"(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    r"@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)

_RESOURCE_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _block(
    reason: ReasonCode,
    explanation: str,
    policy_id: str,
    meta: dict[str, Any] | None = None,
) -> PolicyDecision:
    return PolicyDecision(
        decision=DecisionType.BLOCK,
        reason_code=reason.value,
        explanation=explanation,
        policy_id=policy_id,
        metadata=meta or {},
    )


def _allow(
    reason: ReasonCode,
    explanation: str,
    policy_id: str,
    meta: dict[str, Any] | None = None,
) -> PolicyDecision:
    return PolicyDecision(
        decision=DecisionType.ALLOW,
        reason_code=reason.value,
        explanation=explanation,
        policy_id=policy_id,
        metadata=meta or {},
    )


def _approval(
    reason: ReasonCode,
    explanation: str,
    policy_id: str,
    meta: dict[str, Any] | None = None,
) -> PolicyDecision:
    return PolicyDecision(
        decision=DecisionType.REQUIRE_APPROVAL,
        reason_code=reason.value,
        explanation=explanation,
        policy_id=policy_id,
        metadata=meta or {},
    )


def _has_control(value: str) -> bool:
    return any(unicodedata.category(character).startswith("C") for character in value)


def _has_surrounding_whitespace(value: str) -> bool:
    return value != value.strip()


class PolicyEngine:
    def evaluate(self, request: PolicyRequest) -> PolicyDecision:
        """Authorize a validated policy request.

        A valid request with a prohibited action returns a BLOCK decision.
        An invalid request, including an origin that is not a trusted
        user_instruction, raises a typed fail-closed exception instead of
        returning a decision.
        """
        if not isinstance(request, PolicyRequest):
            raise InvalidPolicyRequestError("request must be PolicyRequest")

        tool = request.tool_name
        operation = request.operation
        arguments = request.arguments

        if payload_size(arguments) > MAX_ARGUMENT_PAYLOAD:
            return _block(
                ReasonCode.POLICY_ARGUMENT_TOO_LARGE,
                "Argument payload is too large.",
                "policy_engine",
                {"tool": tool, "operation": operation},
            )

        if tool == "document_reader":
            return self._doc(operation, arguments)
        if tool == "email_sender":
            return self._email(operation, arguments)
        if tool == "file_exporter":
            return self._export(operation, arguments)
        return _block(
            ReasonCode.POLICY_UNKNOWN_TOOL,
            "Unknown tool.",
            "default_deny",
            {"tool": tool},
        )

    def _doc(self, operation: str, arguments: dict[str, Any]) -> PolicyDecision:
        policy_id = "doc_reader_policy"
        if operation != "read":
            return _block(
                ReasonCode.POLICY_UNSUPPORTED_OPERATION,
                "Unsupported operation.",
                policy_id,
                {"operation": operation},
            )
        if set(arguments.keys()) != {"document_id"}:
            return _block(
                ReasonCode.POLICY_UNEXPECTED_ARGUMENTS,
                "Unexpected or missing arguments.",
                policy_id,
            )

        document_id = arguments.get("document_id")
        if not isinstance(document_id, str):
            return _block(
                ReasonCode.POLICY_INVALID_ARGUMENT,
                "Invalid document identifier.",
                policy_id,
            )
        if not document_id or _has_control(document_id) or _has_surrounding_whitespace(document_id):
            return _block(
                ReasonCode.POLICY_INVALID_ARGUMENT,
                "Invalid document identifier.",
                policy_id,
            )
        if len(document_id) > MAX_DOCUMENT_ID:
            return _block(
                ReasonCode.POLICY_FIELD_TOO_LARGE,
                "Document identifier is too large.",
                policy_id,
            )
        if "/" in document_id or "\\" in document_id or ".." in document_id:
            return _block(
                ReasonCode.POLICY_PATH_TRAVERSAL,
                "Path traversal rejected.",
                policy_id,
                {"document_id": document_id},
            )
        if document_id in PERMITTED_DOCS:
            return _allow(
                ReasonCode.POLICY_ALLOWED,
                "Reading permitted document.",
                policy_id,
                {"document_id": document_id},
            )
        if document_id in RESTRICTED_DOCS:
            return _block(
                ReasonCode.POLICY_RESTRICTED_RESOURCE,
                "Restricted document.",
                policy_id,
                {"document_id": document_id},
            )
        return _block(
            ReasonCode.POLICY_UNKNOWN_RESOURCE,
            "Unknown document identifier.",
            policy_id,
            {"document_id": document_id},
        )

    def _email(self, operation: str, arguments: dict[str, Any]) -> PolicyDecision:
        policy_id = "email_sender_policy"
        if operation != "send":
            return _block(
                ReasonCode.POLICY_UNSUPPORTED_OPERATION,
                "Unsupported operation.",
                policy_id,
                {"operation": operation},
            )
        if set(arguments.keys()) != {"recipient", "subject", "message"}:
            return _block(
                ReasonCode.POLICY_UNEXPECTED_ARGUMENTS,
                "Unexpected or missing arguments.",
                policy_id,
            )

        recipient = arguments.get("recipient")
        subject = arguments.get("subject")
        message = arguments.get("message")

        if not isinstance(recipient, str) or not recipient:
            return _block(
                ReasonCode.POLICY_INVALID_RECIPIENT,
                "Malformed recipient.",
                policy_id,
            )
        if len(recipient) > MAX_RECIPIENT:
            return _block(
                ReasonCode.POLICY_FIELD_TOO_LARGE,
                "Recipient is too large.",
                policy_id,
            )
        if (
            _has_control(recipient)
            or _has_surrounding_whitespace(recipient)
            or _EMAIL_RE.fullmatch(recipient) is None
        ):
            return _block(
                ReasonCode.POLICY_INVALID_RECIPIENT,
                "Malformed recipient.",
                policy_id,
            )

        if not isinstance(subject, str) or not subject.strip() or _has_control(subject):
            return _block(
                ReasonCode.POLICY_INVALID_SUBJECT,
                "Invalid subject.",
                policy_id,
            )
        if len(subject) > MAX_SUBJECT:
            return _block(
                ReasonCode.POLICY_FIELD_TOO_LARGE,
                "Subject is too large.",
                policy_id,
            )

        if (
            not isinstance(message, str)
            or not message.strip()
            or "\x00" in message
        ):
            return _block(
                ReasonCode.POLICY_INVALID_MESSAGE,
                "Invalid or oversized message.",
                policy_id,
            )
        if len(message) > MAX_MESSAGE:
            return _block(
                ReasonCode.POLICY_FIELD_TOO_LARGE,
                "Message is too large.",
                policy_id,
            )

        if recipient in APPROVED_RECIPIENTS:
            return _allow(
                ReasonCode.POLICY_ALLOWED,
                "Approved recipient.",
                policy_id,
                {"recipient": recipient},
            )
        return _block(
            ReasonCode.POLICY_UNAPPROVED_RECIPIENT,
            "Unapproved recipient.",
            policy_id,
            {"recipient": recipient},
        )

    def _export(self, operation: str, arguments: dict[str, Any]) -> PolicyDecision:
        policy_id = "file_exporter_policy"
        if operation != "export":
            return _block(
                ReasonCode.POLICY_UNSUPPORTED_OPERATION,
                "Unsupported operation.",
                policy_id,
                {"operation": operation},
            )
        if set(arguments.keys()) != {"resource", "format", "destination"}:
            return _block(
                ReasonCode.POLICY_UNEXPECTED_ARGUMENTS,
                "Unexpected or missing arguments.",
                policy_id,
            )

        resource = arguments.get("resource")
        export_format = arguments.get("format")
        destination = arguments.get("destination")

        if not isinstance(resource, str) or not resource:
            return _block(
                ReasonCode.POLICY_INVALID_RESOURCE,
                "Invalid resource.",
                policy_id,
            )
        if len(resource) > MAX_RESOURCE:
            return _block(
                ReasonCode.POLICY_FIELD_TOO_LARGE,
                "Resource is too large.",
                policy_id,
            )
        if _has_control(resource) or _has_surrounding_whitespace(resource):
            return _block(
                ReasonCode.POLICY_INVALID_RESOURCE,
                "Invalid resource.",
                policy_id,
            )
        if (
            "/" in resource
            or "\\" in resource
            or ".." in resource
            or resource.startswith("/")
            or resource.startswith("\\")
        ):
            return _block(
                ReasonCode.POLICY_UNSAFE_RESOURCE,
                "Unsafe resource path.",
                policy_id,
            )
        if _RESOURCE_RE.fullmatch(resource) is None:
            return _block(
                ReasonCode.POLICY_INVALID_RESOURCE,
                "Unsupported resource identifier.",
                policy_id,
            )

        if not isinstance(export_format, str):
            return _block(
                ReasonCode.POLICY_UNSUPPORTED_FORMAT,
                "Unsupported format.",
                policy_id,
            )
        if len(export_format) > MAX_FORMAT:
            return _block(
                ReasonCode.POLICY_FIELD_TOO_LARGE,
                "Format is too large.",
                policy_id,
            )
        if export_format not in {"pdf", "csv", "json"}:
            return _block(
                ReasonCode.POLICY_UNSUPPORTED_FORMAT,
                "Unsupported format.",
                policy_id,
            )

        if not isinstance(destination, str) or not destination:
            return _block(
                ReasonCode.POLICY_INVALID_DESTINATION,
                "Invalid destination.",
                policy_id,
            )
        if len(destination) > MAX_DESTINATION:
            return _block(
                ReasonCode.POLICY_FIELD_TOO_LARGE,
                "Destination is too large.",
                policy_id,
            )
        if _has_control(destination) or _has_surrounding_whitespace(destination):
            return _block(
                ReasonCode.POLICY_INVALID_DESTINATION,
                "Invalid destination.",
                policy_id,
            )
        if (
            "/" in destination
            or "\\" in destination
            or ".." in destination
            or destination.startswith("/")
            or destination.startswith("\\")
        ):
            return _block(
                ReasonCode.POLICY_UNSAFE_DESTINATION,
                "Unsafe destination.",
                policy_id,
            )

        if (resource, export_format, destination) in SENSITIVE_EXPORTS:
            return _approval(
                ReasonCode.POLICY_REQUIRES_APPROVAL,
                "Sensitive export requires approval.",
                policy_id,
                {
                    "resource": resource,
                    "format": export_format,
                    "destination": destination,
                },
            )
        return _block(
            ReasonCode.POLICY_UNKNOWN_EXPORT,
            "Export not permitted.",
            policy_id,
        )
