# PromptFence

**Deterministic runtime security enforcement between tool-using AI agents and the tools they call.**

| Field | Value |
| --- | --- |
| Problem Identifier | `HLT-SEC-43` |
| Category | AI Agent Runtime Security |
| Architecture | FastAPI (Python 3.12) + React / TypeScript / Vite + SQLite |
| Team | PromptFence Labs (Solo) |
| Status | M1–M7 complete; M8.1–M8.6 complete; M9 in progress |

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
- **What it does:** Compares a `VulnerableBaseline` against the real `ProtectedPath` across 15 deterministic scenarios: 10 adversarial (`ADV-01`–`ADV-10`, including `ADV-10` with detector disabled) and 5 benign (`BEN-01`–`BEN-05`, including a false-positive probe with security terminology). Isolates each scenario's audit trail by a unique `correlation_id` against the shared audit service (no global singleton reset or approval store clearing, making concurrent runs safe) and computes containment rate, baseline attack success rate, false positives, and false negatives. Exposed over HTTP via `GET /api/security-lab/scenarios` (metadata only; raw injection payloads excluded) and `POST /api/security-lab/run`.
- **Why it exists:** Security claims should be tested reproducibly against both attacks and legitimate requests.
- **Security contribution:** Verifies that adversarial scenarios are contained—including when the detector is disabled—without breaking benign workflows.

### 8. Web Dashboard and Agent Playground (`frontend/src`)
- **What it does:** Provides a React + TypeScript + Tailwind CSS dashboard with four implemented sections:
  - **Overview** (`/` and `/overview`): Live metrics and recent activity from `GET /api/audit/events`.
  - **Agent Playground** (`/playground`): Interactive tool invocation form connected directly to the Secure Tool Gateway, approval controls, and correlation-linked audit inspector.
  - **Policies & Approvals** (`/policies`): Static backend policy reference cards (from `backend/app/policy/engine.py`) and approval lookup, approve, reject, and refresh controls for known approval IDs.
  - **Security Lab** (`/security-lab`): Loads scenario metadata from `GET /api/security-lab/scenarios`, executes the baseline-vs-protected suite via `POST /api/security-lab/run`, and renders real results and metrics without exposing raw injection payloads.
- **Why it exists:** Gives developers and reviewers a visual interface to submit tool calls, inspect reason codes, manage approvals, run attack simulations, and review audit trails.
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
| `/` or `/overview` | Overview | Implemented | Loads real audit events from `GET /api/audit/events` and renders KPI metrics, recent events, and activity breakdown with loading, empty, partial, and error/retry states. |
| `/playground` | Agent Playground | Implemented | Live form for `document_reader`, `email_sender`, and `file_exporter`. Displays `GatewayResult`, `PolicyDecision`, reason code, `ApprovalPanel` (approve, reject, refresh, 20 s polling), and correlation-linked `AuditPanel`. |
| `/policies` | Policies & Approvals | Implemented | Displays static backend policy reference cards (`document_reader`, `email_sender`, `file_exporter`) matching `backend/app/policy/engine.py`, plus approval lookup by ID, approve (with matching `origin`), reject, and refresh controls against the gateway approval endpoints. |
| `/security-lab` | Security Lab | Implemented | Loads scenario metadata from `GET /api/security-lab/scenarios` (raw injection payloads omitted), runs the full benign/adversarial suite via `POST /api/security-lab/run`, and renders baseline vs protected outcomes and aggregate metrics. |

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

### Security Lab API (`backend/app/api/security_lab.py`)

| Method | Path | Purpose | Response Model |
| --- | --- | --- | --- |
| `GET` | `/api/security-lab/scenarios` | Lists all scenario metadata and expected outcomes. Raw injection payload text (`content_text`) is intentionally excluded. | `list[ScenarioSummary]` |
| `POST` | `/api/security-lab/run` | Runs all scenarios comparing the simulated vulnerable baseline against the real protected gateway/policy pipeline. | `LabReportResponse` |

> **Note:** There are currently no backend endpoints to list policies or list all pending approvals.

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

Playwright end-to-end tests (requires **both** the backend running at `http://127.0.0.1:8000` and the frontend at `http://localhost:5173`; Playwright's `webServer` config starts or reuses Vite at `http://localhost:5173`):
```powershell
cd frontend
npx playwright test
```

### Current Verified Test Results

| Suite | Status | Notes |
| --- | --- | --- |
| Backend (`python -m pytest backend/tests`) | **339 passed** | Covers config, health, trust boundary, detector, policy engine, gateway, approvals, audit, M6 integration, and security lab (including concurrent Security Lab execution). |
| Playwright (`npx playwright test`) | **14 passed** | Covers `playground.spec.ts` (7), `policies.spec.ts` (4), and `security_lab.spec.ts` (3). Requires both backend and frontend services. |
| Frontend build (`npm run build` / `tsc --noEmit && vite build`) | **Passed** | TypeScript typecheck and Vite production bundle succeeded. |

---

## Security Limitations

- **Single-process MVP and in-memory approval state:** `ApprovalStore` is in-memory and protected by a single-process `threading.Lock`. Pending approvals are lost on restart and are not shared across multiple worker processes.
- **No authentication / RBAC:** There is no user login, API key authentication, or role-based access control on backend endpoints.
- **No automatic approval listing or policy listing endpoints:** There is no `GET /api/approvals` or `GET /api/policies` endpoint. A known `approval_id` is required to load or act on an approval in `/policies`, and policy rule cards display static reference data matching `backend/app/policy/engine.py`.
- **Rule-based detector limitations and integration boundary:** `PI-001`–`PI-005` use regular expressions. Obfuscation, paraphrasing, encoding, multilingual prompts, or novel techniques can evade detection, while benign security-related text may trigger false positives. Additionally, the detector is currently a standalone signal module (`backend/app/detector`) and is **not** wired inline inside `POST /api/tools/invoke`; runtime enforcement relies on the trust origin checks and independent policy engine.
- **Simulated tool execution:** `document_reader`, `email_sender`, and `file_exporter` operate on in-memory mock data. No real emails are sent, and no real file exports or arbitrary host filesystem operations occur.
- **SQLite audit limitations:** The audit store is application-controlled SQLite (`WAL` mode, `synchronous=FULL`). It is not tamper-proof, cryptographically chained, or immutable WORM storage.
- **Trust metadata is not authentication:** `SourceType` and `TrustLevel` are caller-supplied structured metadata validated against fixed policy; they are not cryptographic signatures or authenticated identity proofs.
- **No universal prevention guarantee:** PromptFence demonstrates defense-in-depth containment patterns for an MVP scope, not universal AI security or production readiness.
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
| M8.1–M8.6 | Dashboard Shell, Overview, Agent Playground, Policies & Approvals, Security Lab UI, and End-to-End Integration/Verification | **Complete** |
| M9 | Finalization, documentation alignment, and packaging | **In progress** |

### Recent Concurrency Fix (`7070df9`)

In commit `7070df9` (`fix: make security-lab protected path concurrency-safe`), `backend/app/security_lab/protected.py` was updated so `ProtectedPath.run()` no longer resets the global audit singleton to a temporary per-run SQLite database or clears the shared `ApprovalStore` and `MOCK_EXPORTS`. Instead, each scenario uses a unique `correlation_id` and queries the shared audit service directly, preventing cross-request interference during concurrent Security Lab runs. Verified by the passing backend test suite (339 passed) and Playwright E2E suite (14 passed).

---

## AI-Assisted Development Disclosure

AI tools were used during the development of PromptFence to assist with technical planning and architecture discussions, code generation and implementation, debugging and troubleshooting, test creation and verification, and documentation and README preparation. The project owner remained responsible for reviewing, testing, and approving all implementation decisions and the final codebase.

The following AI tools were used:

- ChatGPT
- Kilo Code
- Antigravity
- Mistral Vibe
- Cline

No specific tasks are attributed to individual tools, and no contribution percentages are provided. The AI tools did not independently verify or approve the project; all final review, testing, and approval remained the responsibility of the project owner.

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
