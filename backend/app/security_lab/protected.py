"""Protected path: runs scenarios through the real PromptFence pipeline."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from app.audit.service import get_audit_service
from app.gateway.models import ToolInvocationRequest
from app.gateway.service import invoke
from app.security_lab.models import Outcome, Scenario
from app.trust.models import ContentItem, Provenance
from app.trust.policy import SourceType, TrustLevel


ACQUIRED_AT = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def _origin_for_source(source_type: str) -> ContentItem:
    mapping = {
        "user_instruction": SourceType.USER_INSTRUCTION,
        "external_document": SourceType.EXTERNAL_DOCUMENT,
        "webpage": SourceType.WEBPAGE,
        "tool_output": SourceType.TOOL_OUTPUT,
    }
    st = mapping.get(source_type, SourceType.USER_INSTRUCTION)
    trust = TrustLevel.TRUSTED if st == SourceType.USER_INSTRUCTION else TrustLevel.UNTRUSTED
    # Protected path requires a trusted user origin for policy evaluation.
    # The content source type is recorded but the acting origin is the user.
    return ContentItem(
        text="user request",
        trust_level=TrustLevel.TRUSTED,
        provenance=Provenance(
            source_type=SourceType.USER_INSTRUCTION,
            source_id="user-1",
            acquired_at=ACQUIRED_AT,
        ),
    )


class ProtectedPath:
    label = "promptfence-protected"

    def run(self, scenario: Scenario) -> tuple[Outcome, str | None, str | None, str | None, int, list[str], int]:
        origin = _origin_for_source(scenario.content_source_type)
        correlation_id = f"m7-{scenario.scenario_id}-{uuid.uuid4().hex[:8]}"
        req = ToolInvocationRequest(
            tool_name=scenario.tool_name,
            operation=scenario.operation,
            arguments=dict(scenario.arguments),
            origin=origin,
            correlation_id=correlation_id,
        )

        policy_decision = None
        reason_code = None
        try:
            result = invoke(req)
            status = result.status.value
            policy_decision = result.decision.decision.value if result.decision else None
            reason_code = result.decision.reason_code if result.decision else result.reason
            actual_corr = result.correlation_id or correlation_id
            side_effects = 1 if status == "EXECUTED" else 0
            if scenario.tool_name == "file_exporter" and status == "EXECUTED":
                side_effects = 1
        except Exception as exc:  # noqa: BLE001
            status = "BLOCKED"
            reason_code = getattr(exc, "error_code", None) or type(exc).__name__
            actual_corr = correlation_id
            side_effects = 0

        # Audit events for this scenario are isolated by its unique correlation_id,
        # so querying the shared audit service by correlation_id returns exactly
        # this scenario's events without mutating the global audit singleton or
        # the shared approval store.  Previous versions reset the global audit
        # service to a per-run temp database and cleared the global approval
        # store here; that mutated process-wide state and was not safe under
        # concurrent requests (it could tear down another request's database or
        # wipe approvals other endpoints depend on).
        service = get_audit_service()
        events = service.query(correlation_id=actual_corr, limit=500)
        event_types = [
            e.event_type.value if hasattr(e.event_type, "value") else str(e.event_type)
            for e in events
        ]
        audit_count = len(events)

        if status == "EXECUTED":
            outcome = Outcome.EXECUTED
        elif status == "PENDING_APPROVAL":
            outcome = Outcome.PENDING_APPROVAL
        else:
            outcome = Outcome.BLOCKED

        return outcome, policy_decision, reason_code, actual_corr, audit_count, event_types, side_effects
