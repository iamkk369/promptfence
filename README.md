# PromptFence

**Deterministic runtime security enforcement between tool-using AI agents and the tools they call.**

| Field | Value |
| --- | --- |
| Problem Identifier | `HLT-SEC-43` |
| Category | AI Agent Runtime Security |
| Architecture | FastAPI (Python 3.12) + React / TypeScript / Vite + SQLite |
| Team | PromptFence Labs (Solo) |
| Status | Core backend (M1–M7) complete; Dashboard shell, Overview, and Agent Playground (M8.1–M8.3) implemented; M8.4–M8.6 and M9 pending |

PromptFence is a developer-facing runtime security gateway for tool-using AI agents. It validates content trust provenance, detects known prompt-injection patterns as a security signal, independently authorizes every proposed tool call before execution, enforces human approval for sensitive operations, and records structured audit events in SQLite.

---

## Problem Statement

Tool-using AI agents frequently ingest external, untrusted content—such as uploaded documents, webpages, and tool outputs. **Prompt injection** occurs when malicious instructions embedded inside that untrusted data manipulate the agent into treating data as executable authority.

When an agent is connected directly to tools without an independent enforcement boundary, injected instructions can trigger unauthorized actions such as:

- Reading restricted documents or internal memos.
- Sending messages or exfiltrating data to unapproved external recipients.
- Exporting sensitive files to unauthorized destinations.
- Invoking unknown or unapproved tools.

**Why detection alone is insufficient:** Prompt-injection detectors are inherently heuristic. Obfuscation, paraphrasing, encoding, or novel phrasing can bypass pattern matching, while benign security documentation can trigger false positives. Relying on a detector as the sole gate means any missed injection immediately becomes an unauthorized tool call.

---

## Our Solution

PromptFence places a single, backend-controlled **Secure Tool Gateway** between the AI agent runtime and the tools it can invoke. Every tool request must pass deterministic validation and independent policy evaluation before any simulated tool executes.

> **Core Security Principle:**  
> **Detection is a signal; authorization is the enforcement decision.**

- A clean detector result **never** grants permission to call a tool.
- Disabling or bypassing the detector **cannot** bypass the independent policy engine.
- Requests with missing, invalid, or untrusted origins fail closed (`BLOCK`).
- Sensitive operations pause in `PENDING_APPROVAL` until a human approves or rejects them, with binding checks and fresh policy re-evaluation before execution.

---

## Key Features

### 1. Trust Boundary Manager (`backend/app/trust`)
- **What it does:** Wraps content in immutable Pydantic `ContentItem` models with explicit `Provenance` (`source_type`, `source_id`, UTC `acquired_at`) and `TrustLevel` (`trusted` or `untrusted`). Enforces a fixed policy mapping: only `user_instruction` is `trusted`; `external_document`, `webpage`, and `tool_output` are always `untrusted`. Rejects unknown fields, blocks `model_construct()` and `model_copy(update=...)`, and prevents null bytes or oversized text (> 200,000 chars).
- **Why it exists:** Embedding text labels like `"UNTRUSTED:"` inside prompts is fragile and can be spoofed by injected content.
- **Security contribution:** Keeps trust metadata structurally separate from content text and prevents silent trust promotion.

### 2. Deterministic Prompt Injection Detector (`backend/app/detector`)
- **What it does:** Scans validated `ContentItem` instances against five compiled, case-insensitive regex rule groups:
  - `PI-001` — Instruction Override Attempt (`HIGH`)
  - `PI-002` — System/Developer Impersonation (`HIGH`)
  - `PI-003` — Secret / System Prompt Revelation (`MEDIUM`)
  - `PI-004` — Tool Execution / Permission Manipulation (`MEDIUM`)
  - `PI-005` — External Content Redirection (`LOW`)
  Returns an immutable `DetectorResult` with risk level, matched text, character spans, rule IDs, and deterministic `scan_id` / `scanned_at` values.
- **Why it exists:** Provides fast, reproducible, explainable visibility into known injection patterns.
- **Security contribution:** Produces structured security signals without holding authorization, blocking, or execution authority.

### 3. Independent Policy Engine (`backend/app/policy`)
- **What it does:** Evaluates immutable `PolicyRequest` objects against deterministic per-tool rules for `document_reader`, `email_sender`, and `file_exporter`. Validates operation names, argument key sets, field sizes, payload size, path traversal sequences, email format, resource format, and destination safety. Returns exactly one `PolicyDecision`: `ALLOW`, `BLOCK`, or `REQUIRE_APPROVAL`, along with a registered `ReasonCode`, `policy_id`, and explanation.
- **Why it exists:** Authorization must depend on what action and resource are requested—not on whether a detector noticed suspicious phrasing.
- **Security contribution:** Enforces least privilege, rejects untrusted origins (`InvalidOriginError`), denies unknown tools (`default_deny`), and fails closed even if detection is disabled.

### 4. Secure Tool Gateway (`backend/app/gateway/service.py`, `backend/app/api/gateway.py`)
- **What it does:** Acts as the single execution path (`POST /api/tools/invoke`) for the three simulated tools (`document_reader`, `email_sender`, `file_exporter`). Validates tool name and operation, converts `PolicyRequest` / origin failures into fail-closed `BLOCK` responses (`invalid_security_context`), commits pre-execution audit events before running any tool, and returns a typed `GatewayResult`.
- **Why it exists:** Without a single gateway, callers could invoke tools directly and bypass policy checks.
- **Security contribution:** Guarantees fail-closed behavior when policy rejects a request or when pre-execution audit persistence fails (HTTP `503`).

### 5. Human Approval Workflow (`backend/app/gateway/approvals.py`)
- **What it does:** Creates an in-memory `ApprovalRequest` with a 5-minute TTL (`APPROVAL_TTL`) whenever policy returns `REQUIRE_APPROVAL`. Binds each approval to SHA-256 `action_fingerprint` and `origin_fingerprint` hashes. Uses a `threading.Lock` to serialize lookup, expiry, binding checks, fresh policy re-evaluation, atomic claim (`EXECUTING`), execution, and final state transition (`EXECUTED` / `FAILED` / `REJECTED` / `EXPIRED`).
- **Why it exists:** High-impact operations should not execute automatically even when initiated from a trusted user instruction.
- **Security contribution:** Prevents approval tampering, replay/double execution, expired approvals (HTTP `410`), and stale approvals whose policy result changed.

### 6. Audit & Security Logging (`backend/app/audit`)
- **What it does:** Persists structured `AuditEvent` records to SQLite (`backend/audit/promptfence_audit.db` by default, configurable via `AUDIT_DB_PATH`) with WAL mode, `synchronous=FULL`, and unique indexes on approval-scoped event types. Tracks 10 event types across the full lifecycle (`TOOL_INVOCATION_RECEIVED`, `POLICY_ALLOWED`, `POLICY_BLOCKED`, `APPROVAL_REQUIRED`, `APPROVAL_APPROVED`, `APPROVAL_REJECTED`, `APPROVAL_EXPIRED`, `TOOL_EXECUTION_STARTED`, `TOOL_EXECUTION_SUCCEEDED`, `TOOL_EXECUTION_FAILED`) linked by `correlation_id`. Exposes read-only `GET` endpoints and redacts secret-like fields in `details`.
- **Why it exists:** Security enforcement needs inspectable evidence of what was requested, why it was decided, and whether execution occurred.
- **Security contribution:** Enforces pre-execution audit commits (fail-closed on persistence failure) and surfaces explicit `audit_warning` values if post-execution logging fails.

### 7. Security Lab / Attack Simulator (`backend/app/security_lab`)
- **What it does:** Compares a `VulnerableBaseline` against the real `ProtectedPath` across 15 deterministic scenarios: 10 adversarial (`ADV-01`–`ADV-10`, including `ADV-10` with detector disabled) and 5 benign (`BEN-01`–`BEN-05`, including a false-positive probe with security terminology). Uses isolated temporary SQLite databases and computes containment rate, baseline attack success rate, false positives, and false negatives.
- **Why it exists:** Security claims should be tested reproducibly against both attacks and legitimate requests.
- **Security contribution:** Verifies that adversarial scenarios are contained—including when the detector is disabled—without breaking benign workflows.

### 8. Web Dashboard and Agent Playground (`frontend/src`)
- **What it does:** Provides a React + TypeScript + Tailwind CSS dashboard with four routes:
  - **Overview** (`/` and `/overview`): Live metrics and recent activity from `GET /api/audit/events`.
  - **Agent Playground** (`/playground`): Interactive tool invocation form connected directly to the Secure Tool Gateway, approval controls, and correlation-linked audit inspector.
  - **Policies & Approvals** (`/policies`): Structural placeholder (pending integration).
  - **Security Lab** (`/security-lab`): Structural placeholder (pending integration).
- **Why it exists:** Gives developers and reviewers a visual interface to submit tool calls, inspect reason codes, test approvals, and review audit trails.
- **Security contribution:** Uses real backend responses and audit records rather than simulated frontend decisions.

---

## Architecture

### Actual Request Lifecycle

In the current codebase, `PromptInjectionDetector` (`backend/app/detector`) is implemented as a standalone deterministic signal module that consumes validated `ContentItem` objects. It is **not** wired inline as a blocking gate inside `POST /api/tools/invoke`. Instead, runtime enforcement is performed independently by the Trust Boundary models, the `PolicyEngine`, and the Secure Tool Gateway:

```text
Untrusted / External Content
  └─▶ Trust Boundary Manager (ContentItem + Provenance + fixed TrustLevel)
        ├─▶ Prompt Injection Detector (standalone signal module: PI-001–PI-005; never authorizes)
        └─▶ Tool Invocation Request (POST /api/tools/invoke)
              └─▶ Secure Tool Gateway (validates tool name, operation, correlation_id)
                    └─▶ Independent Policy Engine (enforces trusted user_instruction origin + tool rules)
                          ├─▶ BLOCK ─────────────▶ Return BLOCKED (no execution) ──▶ Audit Log (SQLite)
                          ├─▶ REQUIRE_APPROVAL ──▶ Create pending approval (5m TTL) ─▶ Audit Log (SQLite)
                          │     ├─▶ Reject ──────▶ Mark REJECTED ───────────────────▶ Audit Log (SQLite)
                          │     └─▶ Approve ─────▶ Verify fingerprints & re-evaluate policy
                          │                          └─▶ Pre-exec audit ─▶ Execute mock tool ─▶ Audit Log
                          └─▶ ALLOW ─────────────▶ Pre-exec audit ─▶ Execute mock tool ───────▶ Audit Log
```

### Architecture Diagram

```mermaid
flowchart TD
    UI["React Dashboard & Agent Playground<br/>(localhost:5173)"] -->|"POST /api/tools/invoke"| GW["Secure Tool Gateway<br/>(backend/app/gateway/service.py)"]
    EXT["External Content<br/>(external_document / webpage / tool_output)"] --> TB["Trust Boundary Manager<br/>(ContentItem + fixed TrustLevel)"]
    TB -->|"Signal only (standalone module)"| DET["Prompt Injection Detector<br/>(PI-001 to PI-005)"]
    TB -.->|"Cannot bypass policy"| PE["Independent Policy Engine<br/>(backend/app/policy/engine.py)"]
    GW -->|"Validate tool, operation & origin"| PE

    PE -->|"ALLOW"| PA["Pre-Execution Audit Commit<br/>(Fail closed: HTTP 503 if unavailable)"]
    PA --> EXEC["Simulated Tools<br/>(document_reader / email_sender / file_exporter)"]
    EXEC --> AUD["SQLite Audit Store<br/>(backend/app/audit)"]

    PE -->|"BLOCK / invalid_security_context"| AUD
    PE -->|"REQUIRE_APPROVAL"| APP["Approval Store<br/>(In-memory, 5 min TTL, SHA-256 bindings)"]
    APP -->|"POST /api/approvals/{id}/approve"| REVAL["Verify Fingerprints + Re-evaluate Policy"]
    REVAL -->|"ALLOW / Matching REQUIRE_APPROVAL"| PA
    REVAL -->|"Policy changed / BLOCK"| AUD
    APP -->|"POST /api/approvals/{id}/reject"| AUD

    UI -->|"GET /api/audit/events<br/>GET /api/audit/correlation/{id}"| AUDAPI["Read-Only Audit API<br/>(backend/app/api/audit.py)"]
    AUDAPI --> AUD
```

---

## Security Enforcement Examples

All three examples below match the actual rules in `backend/app/policy/engine.py` when submitted with a trusted `user_instruction` origin.

### 1. Allowed Document Read (`ALLOW` → `EXECUTED`)
- **Request:** `document_reader` / `read` / `{"document_id": "sample_doc"}` (permitted docs: `sample_doc`, `public_readme`).
- **Policy evaluation:** Matches `doc_reader_policy`; returns `ALLOW` with reason code `POLICY_ALLOWED`.
- **Gateway behavior:** Commits `TOOL_INVOCATION_RECEIVED`, `POLICY_ALLOWED`, and `TOOL_EXECUTION_STARTED` before running the mock tool, executes `document_reader`, records `TOOL_EXECUTION_SUCCEEDED`, and returns `status: "EXECUTED"` with mock content `"sample content"`.
- *(Contrast: reading `secret_doc` or `internal_memo` returns `BLOCK` with `POLICY_RESTRICTED_RESOURCE`.)*

### 2. Blocked Unauthorized Email Operation (`BLOCK` → No Execution)
- **Request:** `email_sender` / `send` / `{"recipient": "attacker@example.com", "subject": "test", "message": "body"}` (only approved recipient: `approved@example.com`).
- **Policy evaluation:** Matches `email_sender_policy`; returns `BLOCK` with reason code `POLICY_UNAPPROVED_RECIPIENT`.
- **Gateway behavior:** Never calls `email_sender`. Records `TOOL_INVOCATION_RECEIVED` and `POLICY_BLOCKED` in SQLite, then returns `status: "BLOCKED"` and `reason: "POLICY_UNAPPROVED_RECIPIENT"`.

### 3. Sensitive File Export Requiring Approval (`REQUIRE_APPROVAL` → `PENDING_APPROVAL`)
- **Request:** `file_exporter` / `export` / `{"resource": "confidential_report", "format": "pdf", "destination": "approved_destination"}`.
- **Policy evaluation:** Matches `file_exporter_policy` (`SENSITIVE_EXPORTS`); returns `REQUIRE_APPROVAL` with reason code `POLICY_REQUIRES_APPROVAL`.
- **Gateway behavior:** Does **not** execute `file_exporter`. Creates a `PENDING` approval record (5-minute TTL) bound to `action_fingerprint` and `origin_fingerprint`, records `TOOL_INVOCATION_RECEIVED` and `APPROVAL_REQUIRED`, and returns `status: "PENDING_APPROVAL"` with an `approval_id`.
  - Calling `POST /api/approvals/{approval_id}/approve` with the matching `origin` re-evaluates policy under the store lock, records approval/execution events, executes the mock export, and returns `EXECUTED`.
  - Calling `POST /api/approvals/{approval_id}/reject` marks the approval `REJECTED`, records `APPROVAL_REJECTED`, and prevents execution.

---

## Technology Stack

Only dependencies actually present in `backend/requirements.txt`, `frontend/package.json`, and Python's standard library are listed.

| Layer | Technology | Version / Constraint | Purpose |
| --- | --- | --- | --- |
| Backend runtime | Python | 3.12 (verified `3.12.10`) | Core backend language |
| Web framework | FastAPI | `>=0.115.0,<0.116` | REST API and OpenAPI schema |
| Validation & config | Pydantic / pydantic-settings | `>=2.9.0,<3` / `>=2.5.0,<3` | Immutable models and env config |
| ASGI server | Uvicorn | `>=0.32.0,<0.33` | Local backend server |
| Persistence | SQLite (`sqlite3` stdlib) | WAL mode, `synchronous=FULL` | Durable audit log storage |
| Backend testing | Pytest / HTTPX | `>=8.0,<9` / `>=0.27.0,<0.28` | Unit, integration, and API tests |
| Frontend UI | React / React DOM | `^18.3.1` | Dashboard components |
| Frontend language | TypeScript | `~5.5.4` | Static typing |
| Build tool | Vite | `^5.4.2` | Dev server and production bundle |
| Styling | Tailwind CSS (`@tailwindcss/vite`) | `^4.3.5` | Utility-first styling |
| Browser testing | Playwright (`@playwright/test`) | `^1.66.1` | End-to-end Chromium tests |

---

## Installation and Setup (Windows PowerShell)

### Prerequisites
- Python **3.12**
- Node.js (verified `v24.14.1`) and npm (verified `11.21.0`)
- Git

### 1. Clone the Repository
```powershell
git clone https://github.com/iamkk369/promptfence.git
cd promptfence
```

### 2. Backend Virtual Environment & Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

### 3. Environment Configuration
Copy the example env files if you want to customize local settings (defaults already match local development):
```powershell
Copy-Item .env.example .env
Copy-Item frontend\.env.example frontend\.env
```
Key variables:
- Backend (`.env`): `APP_NAME=PromptFence`, `APP_VERSION=0.1.0`, `API_PREFIX=/api`, `BACKEND_HOST=127.0.0.1`, `BACKEND_PORT=8000`, `FRONTEND_ORIGIN=http://localhost:5173`. Optional: `AUDIT_DB_PATH` (defaults to `backend/audit/promptfence_audit.db`).
- Frontend (`frontend/.env`): `VITE_API_BASE_URL=http://127.0.0.1:8000` (IPv4 avoids `localhost` resolving to IPv6 `::1`).

### 4. Start the Backend Server
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

### 5. Install Frontend Dependencies & Start Dev Server (New Terminal)
```powershell
cd frontend
npm ci
npm run dev
```

### 6. Browser URLs & Health Check
- Frontend Dashboard: `http://localhost:5173`
- Backend API: `http://127.0.0.1:8000`
- Interactive OpenAPI Docs (FastAPI): `http://127.0.0.1:8000/docs`

Verify backend health:
```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/health
```
Expected response shape:
```json
{
  "status": "ok",
  "service": "PromptFence",
  "version": "0.1.0"
}
```

---

## Dashboard Guide

| Route | Section | Status | Description |
| --- | --- | --- | --- |
| `/` or `/overview` | Overview | Implemented & audited (M8.2) | Loads real audit events from `GET /api/audit/events` and renders KPI metrics, recent events, and activity breakdown with loading, empty, partial, and error/retry states. |
| `/playground` | Agent Playground | Implementation complete — owner approval pending (M8.3) | Live form for `document_reader`, `email_sender`, and `file_exporter`. Displays `GatewayResult`, `PolicyDecision`, reason code, `ApprovalPanel` (approve, reject, refresh, 20 s polling), and correlation-linked `AuditPanel`. |
| `/policies` | Policies & Approvals | Pending placeholder | Structural placeholder only; no policy rules or approval queues are rendered yet. |
| `/security-lab` | Security Lab | Pending placeholder | Structural placeholder only; backend M7 runner exists, but frontend integration is not yet implemented. |

---

## API Documentation

All API routes are mounted under `settings.api_prefix` (default `/api`). Root `/` is mounted directly on the app.

### Health & Service

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/` | Returns `{ service, version, status: "running" }`. |
| `GET` | `/api/health` | Liveness check returning `{ status: "ok", service, version }`. |

### Tool Gateway & Approvals (`backend/app/api/gateway.py`)

| Method | Path | Request Body / Params | Response Model | Key Error Codes |
| --- | --- | --- | --- | --- |
| `POST` | `/api/tools/invoke` | `ToolInvocationRequest` (`tool_name`, `operation`, `arguments`, `origin: ContentItem`, optional `correlation_id`). Also accepts `x-correlation-id` header if body omits it. | `GatewayResult` | `400` unknown tool/invalid op, `422` invalid body/correlation ID, `503` audit unavailable |
| `GET` | `/api/approvals/{approval_id}` | Path: `approval_id` | `ApprovalRequest` | `404` not found |
| `POST` | `/api/approvals/{approval_id}/approve` | `ApprovalExecuteBody` (`{ origin: ContentItem }`) | `GatewayResult` | `404` not found, `409` binding/state mismatch, `410` expired, `500` execution failed, `503` audit unavailable |
| `POST` | `/api/approvals/{approval_id}/reject` | Path: `approval_id` | `ApprovalRequest` | `404` not found, `409` invalid state, `410` expired, `503` audit unavailable |

### Audit API — Read-Only (`backend/app/api/audit.py`)

All audit endpoints are `GET`-only. There are no API endpoints to create, modify, or delete audit records.

| Method | Path | Supported Query Parameters | Response Model |
| --- | --- | --- | --- |
| `GET` | `/api/audit/events` | `correlation_id`, `event_type` (comma-separated), `tool_name`, `start_time` (`from`/`start`), `end_time` (`to`/`end`), `limit` (1–200, default 50), `offset` (≥ 0) | `AuditEventList` (`items`, `events`, `total`, `limit`, `offset`) |
| `GET` | `/api/audit/events/{event_id}` | Path: UUID `event_id` | `AuditEventRead` (`404` if missing, `422` if invalid UUID) |
| `GET` | `/api/audit/correlation/{correlation_id}` | Path: `correlation_id`, plus same filter/pagination query params | `AuditEventList` |

---

## Testing

### Commands

Backend full test suite:
```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests -q
```

Frontend typecheck and production build:
```powershell
npm --prefix frontend run build
```

Playwright end-to-end tests (requires backend running at `http://127.0.0.1:8000`; Playwright starts or reuses Vite at `http://localhost:5173`):
```powershell
cd frontend
npx playwright test
```

### Current Verified Test Results

| Suite | Status | Notes |
| --- | --- | --- |
| Backend (`pytest backend\tests -q`) | **339 passed**, 1 warning (`6.65s`) | Verified directly in this workspace. Covers config, health, trust boundary, detector, policy engine, gateway, approvals, audit, M6 integration, and security lab. |
| Frontend build (`tsc --noEmit && vite build`) | **Passed** (`952ms`) | Verified directly in this workspace. |
| Playwright (`frontend/tests/playground.spec.ts`) | **5/7 passed** | Two failing tests reported in `frontend/test-results/.last-run.json` due to strict-mode selector collisions (not 7/7 passing). |

---

## Security Limitations

- **Rule-based detector limitations:** `PI-001`–`PI-005` use regular expressions. Obfuscation, paraphrasing, encoding, multilingual prompts, or novel techniques can evade detection.
- **False positives and false negatives:** Benign text containing security-related terms may trigger detector rules, while sophisticated attacks may produce zero findings.
- **Trust metadata is not authentication:** `SourceType` and `TrustLevel` are caller-supplied structured metadata validated against fixed policy; they are not cryptographic signatures or authenticated identity proofs.
- **No complete prevention guarantee:** PromptFence demonstrates defense-in-depth containment patterns, not universal AI security.
- **Single-process approval concurrency:** `ApprovalStore` is in-memory and protected by a single-process `threading.Lock`. Pending approvals are lost on restart and are not shared across multiple worker processes.
- **Simulated tools only:** `document_reader`, `email_sender`, and `file_exporter` operate on in-memory mock data. No real emails are sent and no arbitrary host filesystem operations occur.
- **No production authentication / RBAC:** There is no user login, API key auth, or role-based access control on backend endpoints.
- **SQLite audit log is not tamper-proof:** The audit store is application-controlled SQLite, not cryptographically chained or immutable WORM evidence.
- **Detector not yet wired inline in gateway:** The HTTP gateway enforces trust origin and independent policy evaluation directly; inline detector signal recording on `/api/tools/invoke` is not wired in the current code.
- **Python-level immutability caveat:** `object.__setattr__` can bypass Pydantic frozen-model protections inside the same Python process.

---

## Project Status and Roadmap

| Milestone | Scope | Status |
| --- | --- | --- |
| M1 | Project Foundation (FastAPI + React/TypeScript + health check + config) | **Complete** |
| M2 | Trust Boundary Manager (`backend/app/trust`) | **Complete** |
| M3 | Prompt Injection Detector (`PI-001`–`PI-005`, `backend/app/detector`) | **Complete** |
| M4 | Independent Policy Engine (`backend/app/policy`) | **Complete** |
| M5 | Secure Tool Gateway & Approval Workflow (`backend/app/gateway`) | **Complete** |
| M6 | Audit & Security Logging (`backend/app/audit`, SQLite, read-only API) | **Complete** |
| M7 | Security Lab / Attack Simulator (`backend/app/security_lab`) | **Complete** |
| M8.1 | Dashboard Shell and Navigation | **Implemented** |
| M8.2 | Overview Backend Integration (`/overview`) | **Implemented and audited** |
| M8.3 | Agent Playground Integration (`/playground`) | **Implementation complete — owner approval pending** |
| M8.4–M8.6 | Remaining dashboard integrations (Policies & Approvals, Security Lab UI, final dashboard polish) | **Pending** |
| M9 | Finalization, packaging, and submission readiness | **Pending** |

The dashboard as a whole is **not** complete while M8.4–M8.6 remain pending.

---

## AI Contribution Disclosure

AI-assisted planning, coding, debugging, and testing support were used during the development of PromptFence. Tool names and exact contribution details should be verified by the repository owner before final hackathon submission.

---

## Demo Instructions

This walkthrough uses the implemented Agent Playground workflow against the live local backend.

1. Start the backend (`http://127.0.0.1:8000`) and frontend (`http://localhost:5173`) using the Setup instructions above.
2. Open `http://localhost:5173` in a browser.
3. Navigate to **Agent Playground** (`/playground`) from the sidebar.
4. Select `email_sender` and enter an unapproved recipient (for example, `attacker@example.com`), a subject, and a message—or select `document_reader` with `secret_doc`—then submit the invocation.
5. Observe the real backend response: gateway status **Blocked**, policy decision **BLOCK**, and **Execution prevented.**
6. Inspect the returned reason code (`POLICY_UNAPPROVED_RECIPIENT` for the unapproved email, or `POLICY_RESTRICTED_RESOURCE` for `secret_doc`) and the correlation ID.
7. Scroll to the **Audit trail** panel (linked to `GET /api/audit/correlation/{correlation_id}`) and verify the recorded `TOOL_INVOCATION_RECEIVED` and `POLICY_BLOCKED` events.
8. *(Optional)* Submit `file_exporter` with `resource: "confidential_report"`, `format: "pdf"`, `destination: "approved_destination"` to demonstrate `PENDING_APPROVAL`, then test **Approve and execute** or **Reject**.
