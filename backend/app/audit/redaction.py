"""Central redaction and data-minimization helpers.

This module is the only place that decides which values may be persisted in
audit details.  It is intentionally conservative:

* known secret-like field names are redacted recursively in dictionaries and
  lists (including camelCase/snake_case key spellings);
* common token/authorization value shapes are redacted even when they appear
  under an innocuous key;
* raw document/email bodies are excluded by explicit per-tool allowlists in
  ``build_safe_arguments``/``build_safe_result``;
* strings and containers are bounded.

Redaction is not a claim of coverage for arbitrary or obfuscated secret
formats.  Unknown encodings, custom headers, and secrets split across fields
can escape detection; the allowlist summary strategy is the primary data
minimization control.
"""

from __future__ import annotations

import math
import re
from typing import Any, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.audit.errors import AuditPersistenceError, AuditUnavailableError
from app.policy.models import PolicyDecision

REDACTED = "[REDACTED]"
TRUNCATED = "...[truncated]"
DEPTH_LIMIT = "[DEPTH_LIMIT]"
UNSERIALIZABLE = "[UNSERIALIZABLE]"

MAX_STRING_LENGTH = 500
MAX_CONTAINER_ITEMS = 50
MAX_DEPTH = 20
MAX_ARGUMENTS_SERIALIZED = 4096
MAX_RESULT_KEYS = 50

# Matches secret-like key names on whole token boundaries (also catches
# camelCase such as accessToken / apiKey after case-folding).
_SENSITIVE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"token|tokens|apikey|api_key|accesskey|accesstoken|refreshtoken|"
    r"idtoken|authtoken|secretkey|clientsecret|privatekey|password|passwd|"
    r"pwd|passphrase|authorization|proxyauthorization|auth|credential|"
    r"credentials|session|sessiontoken|cookie|setcookie"
    r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)

_BEARER_OR_BASIC_RE = re.compile(r"^(?i:bearer|basic)\s+\S+$")
_JWT_RE = re.compile(
    r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$"
)
_PREFIXED_SECRET_RE = re.compile(
    r"^(?:"
    r"sk-(?:live|test)?-[A-Za-z0-9_-]{10,}"
    r"|rk_live_[A-Za-z0-9]{10,}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r")$"
)
_URL_USERINFO_RE = re.compile(r"://[^/@\s]*:[^/@\s]*@")


def is_sensitive_key(key: object) -> bool:
    """Return True when a field name denotes a secret-like value."""
    return _SENSITIVE_KEY_RE.search(str(key)) is not None


def _redact_string(value: str) -> str:
    if _BEARER_OR_BASIC_RE.fullmatch(value) or _JWT_RE.fullmatch(value):
        return REDACTED
    if _PREFIXED_SECRET_RE.fullmatch(value):
        return REDACTED

    if "://" in value:
        try:
            parts = urlsplit(value)
            if parts.query:
                pairs = parse_qsl(parts.query, keep_blank_values=True)
                if any(is_sensitive_key(key) for key, _ in pairs):
                    pairs = [
                        (key, REDACTED if is_sensitive_key(key) else val)
                        for key, val in pairs
                    ]
                    value = urlunsplit(
                        (
                            parts.scheme,
                            parts.netloc,
                            parts.path,
                            urlencode(pairs, doseq=True),
                            parts.fragment,
                        )
                    )
            if _URL_USERINFO_RE.search(value):
                value = _URL_USERINFO_RE.sub(r"://[REDACTED]@", value, count=1)
        except ValueError:
            pass

    if len(value) > MAX_STRING_LENGTH:
        return value[:MAX_STRING_LENGTH] + TRUNCATED
    return value


def redact_value(
    value: Any,
    key: object | None = None,
    depth: int = 0,
) -> Any:
    """Recursively redact secret-like values from *value*.

    Dictionaries and lists/tuples/sets are copied, never mutated.  The input
    may be nested arbitrarily (within ``MAX_DEPTH``).
    """
    if depth > MAX_DEPTH:
        return DEPTH_LIMIT
    if key is not None and is_sensitive_key(key):
        return REDACTED
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for index, (child_key, child_value) in enumerate(value.items()):
            if index >= MAX_CONTAINER_ITEMS:
                result["_redaction_truncated"] = True
                break
            result[str(child_key)] = redact_value(
                child_value, key=child_key, depth=depth + 1
            )
        return result
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        result = [
            redact_value(item, depth=depth + 1) for item in items[:MAX_CONTAINER_ITEMS]
        ]
        if len(items) > MAX_CONTAINER_ITEMS:
            result.append(TRUNCATED)
        return result
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    return UNSERIALIZABLE


def redact_secrets(value: Any) -> Any:
    """Public redaction entry point (alias-friendly name used by callers)."""
    return redact_value(value)


# Common aliases so callers/tests can use a clear name.
redact = redact_secrets
redact_payload = redact_secrets
sanitize = redact_secrets


def redact_mapping(mapping: Mapping[str, Any]) -> dict[str, Any]:
    """Redact a mapping, returning a new JSON-safe dictionary."""
    if not isinstance(mapping, Mapping):
        return redact_value(mapping)  # type: ignore[return-value]
    result: dict[str, Any] = {}
    for index, (key, value) in enumerate(mapping.items()):
        if index >= MAX_CONTAINER_ITEMS:
            result["_redaction_truncated"] = True
            break
        result[str(key)] = redact_value(value, key=key)
    return result


# Per-tool allowlists: only identifiers/booleans that are needed to explain
# the decision are persisted.  Message, subject, body, content, and arbitrary
# argument values are deliberately excluded.
_SAFE_ARGUMENT_KEYS = {
    "document_reader": frozenset({"document_id"}),
    "email_sender": frozenset({"recipient"}),
    "file_exporter": frozenset({"resource", "format", "destination"}),
}

_SAFE_RESULT_KEYS = {
    "document_reader": frozenset({"document_id"}),
    "email_sender": frozenset({"recipient", "recorded"}),
    "file_exporter": frozenset({"resource", "format", "destination", "exported"}),
}


def _safe_scalar(value: Any, max_length: int = 254) -> Any:
    if isinstance(value, str):
        return value[:max_length] + (TRUNCATED if len(value) > max_length else "")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    return redact_value(value)


def build_safe_arguments(tool_name: str | None, arguments: Mapping[str, Any] | None) -> dict[str, Any]:
    """Build a bounded, allowlisted argument summary.

    Keys whose names look secret-like are listed in ``redacted_keys`` but their
    values are never included.  Unknown tools expose only key names.
    """
    safe: dict[str, Any] = {}
    redacted_keys: list[str] = []
    visible_keys: list[str] = []
    if isinstance(arguments, Mapping):
        for key, value in arguments.items():
            key_text = str(key)
            if is_sensitive_key(key_text):
                redacted_keys.append(key_text)
            else:
                visible_keys.append(key_text)
        allowed = _SAFE_ARGUMENT_KEYS.get(tool_name or "", frozenset())
        for key in sorted(allowed):
            if key in arguments:
                safe[key] = _safe_scalar(arguments[key])
    result: dict[str, Any] = {
        "argument_keys": sorted(visible_keys)[:MAX_CONTAINER_ITEMS],
        "redacted_keys": sorted(redacted_keys)[:MAX_CONTAINER_ITEMS],
    }
    if safe:
        result["safe_arguments"] = safe
    if isinstance(arguments, Mapping):
        if len(arguments) > MAX_CONTAINER_ITEMS:
            result["argument_count"] = len(arguments)
            result["arguments_truncated"] = True
        try:
            import json

            if len(json.dumps(arguments, default=str, allow_nan=False)) > MAX_ARGUMENTS_SERIALIZED:
                result["arguments_truncated"] = True
        except (TypeError, ValueError):
            result["arguments_truncated"] = True
    return result


def build_safe_result(tool_name: str | None, result: Any) -> dict[str, Any]:
    """Build a bounded result summary without content/message bodies."""
    if not isinstance(result, Mapping):
        return {"result_type": type(result).__name__}
    safe: dict[str, Any] = {}
    allowed = _SAFE_RESULT_KEYS.get(tool_name or "", frozenset())
    for key in sorted(allowed):
        if key in result:
            safe[key] = _safe_scalar(result[key], max_length=500)
    summary = dict(safe)
    summary["result_keys"] = sorted(str(key) for key in result)[:MAX_RESULT_KEYS]
    if len(result) > MAX_RESULT_KEYS:
        summary["result_truncated"] = True
    return summary


def build_policy_details(decision: Any) -> dict[str, Any]:
    """Build safe metadata/explanation details from a policy decision."""
    details: dict[str, Any] = {}
    explanation = getattr(decision, "explanation", None)
    if isinstance(explanation, str) and explanation:
        details["explanation"] = (
            explanation[:500] + (TRUNCATED if len(explanation) > 500 else "")
        )
    metadata = getattr(decision, "metadata", None)
    if isinstance(metadata, Mapping):
        redacted = redact_mapping(metadata)
        if redacted:
            details["policy_metadata"] = redacted
    return details


def classify_exception(exc: BaseException) -> str:
    """Return a non-sensitive error classification.

    Exception messages are deliberately never returned or stored by callers.
    """
    from app.gateway.exceptions import (
        ApprovalBindingError,
        ApprovalExpiredError,
        ApprovalStateError,
        ExecutionFailedError,
    )
    from app.policy.exceptions import InvalidOriginError, InvalidPolicyRequestError

    if isinstance(exc, AuditUnavailableError):
        return "audit_unavailable"
    if isinstance(exc, AuditPersistenceError):
        return "audit_persistence_failure"
    if isinstance(exc, ApprovalExpiredError):
        return "approval_expired"
    if isinstance(exc, (ApprovalBindingError, ApprovalStateError)):
        return "approval_state_error"
    if isinstance(exc, ExecutionFailedError):
        return "execution_failed"
    if isinstance(exc, (InvalidOriginError, InvalidPolicyRequestError)):
        return "invalid_security_context"
    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return "execution_or_io_error"
    return "internal_error"


def safe_error_details(exc: BaseException) -> dict[str, Any]:
    """Return an exception summary that excludes the message text."""
    return {
        "error_type": type(exc).__name__,
        "error_classification": classify_exception(exc),
    }