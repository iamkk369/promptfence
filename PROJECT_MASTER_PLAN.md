# PromptFence — Project Master Plan

> **Document role:** Single source of truth (SSOT) for product scope, architecture, engineering decisions, milestones, acceptance criteria, and project progress.
>
> **Instruction to every AI coding assistant:** Read this document before planning or changing code. Follow the current milestone and its acceptance criteria. Do not invent completed work, expand scope, change architecture, or modify unrelated files without explicit approval. When implementation evidence changes, propose an update to this document.

---

## 1. Project identity

| Field | Value |
|---|---|
| Project name | PromptFence |
| Short description | Runtime security gateway for tool-using AI agents |
| Repository | `https://github.com/iamkk369/promptfence` |
| Repository visibility | Private |
| Default branch | `main` |
| Hackathon team | PromptFence Labs |
| Participation | Solo |
| Relevant problem statement | HLT-SEC-43 — Prompt-injection containment for AI tools |
| Current development phase | M1–M7 complete and committed; M8 dashboard integration complete and committed; M9 finalization in progress. M9.5 regression verification accepted. |
| Primary implementation language | Python 3.12 for backend; TypeScript for frontend |

**Current verified repository state:** The repository has been created and cloned locally. The initial repository contained `README.md`. Git remote points to `https://github.com/iamkk369/promptfence.git`. The working tree was verified clean on branch `main` at the start of M1/M2. The current HEAD is `7070df96bdfb5fdbb7c7724fad8ce8500e96b981`.

**M3 working-tree state (2026-12-27, historical):** M3 files were committed and pushed. HEAD was `687c14f`. M4–M9 Not started. Documentation/config cleanup changes were uncommitted in the working tree (`README.md`, `PROJECT_MASTER_PLAN.md`, `backend/app/config.py`, `backend/requirements.txt`, new `backend/tests/test_config.py`); no commit or push yet. This describes the state at the time of the M3 completion.

**Hackathon status note:** The team was shown as approved in Craftora. This does not by itself mean that a project submission has been completed or accepted. Follow the live Craftora submission state and organizer instructions. Do not claim a submission is complete until the platform confirms it.

---

## 2. Purpose and problem

AI agents can read external content such as documents, emails, webpages, and tool outputs. That content may contain malicious or misleading instructions. An agent that has access to tools may incorrectly treat those instructions as authority and attempt actions such as accessing restricted resources, sending information to an unapproved recipient, or exporting data.

PromptFence is a **developer-facing security gateway** placed between an AI agent runtime and the tools the agent wants to use. It evaluates proposed tool actions and enforces authorization before any tool is executed.

### Product objective

Build a small, demonstrable, testable system that:

1. Distinguishes trusted instructions from untrusted external content using explicit source metadata.
2. Detects suspicious prompt-injection patterns and explains the detection result.
3. Independently authorizes or rejects every tool action using deterministic security policies.
4. Requires human approval for configured sensitive operations.
5. Records security decisions and execution outcomes for inspection.
6. Demonstrates its behaviour with repeatable benign and adversarial test scenarios.

### What PromptFence is not

- It is not a general-purpose chatbot.
- It is not only a keyword-based prompt-injection detector.
- It does not promise to detect every possible prompt injection.
- It does not provide a universal guarantee that an AI agent is secure.
- The MVP does not connect to real Gmail, send real emails, or access confidential files on the host computer.

---

## 3. Core security principle

> **Detection is a signal; authorization is the enforcement decision.**

The injection detector may flag suspicious content, but it must not be the sole security control. The independent policy engine must evaluate the proposed tool, arguments, resource, destination, source context, and permissions.

Every tool invocation must pass through one backend-controlled Tool Gateway. The agent and frontend must not have a direct path to execute tools outside that gateway.

The gateway must fail closed when required security context is missing, malformed, or cannot be validated. A detector result of “clean” must never override a policy denial.

---

## 4. Intended users and product positioning

**Primary users:**
- AI application and agent developers.
- Security engineers evaluating agent tool-use risks.
- Teams building applications where AI agents can access tools or data.

**Product positioning:** A developer-facing AI agent runtime security platform for inspecting tool requests, enforcing permissions, handling approvals, and reviewing security evidence.

---

## 5. MVP scope

The MVP contains **five core security modules and two supporting components**.

### Core module 1 — Trust Boundary Manager

Responsibilities:
- Represent the origin of content (for example: system instruction, user instruction, uploaded document, webpage, or tool output).
- Assign explicit trust labels based on origin and application policy.
- Preserve source metadata as content moves through the simulated agent workflow.
- Treat external documents, webpages, and tool outputs as untrusted data by default.
- Keep data and instructions structurally distinct; do not rely only on textual labels embedded in a prompt.

Acceptance criteria:
- Each test input has a source type and trust label.
- External content is not silently promoted to trusted instructions.
- Missing or invalid source metadata is handled conservatively.
- Tests cover trusted user intent, untrusted document content, and untrusted tool output.

### Core module 2 — Prompt Injection Detector

Responsibilities:
- Inspect untrusted content for suspicious instruction patterns.
- Return a structured result with a risk level, matched indicators, and human-readable reason.
- Keep detection explainable and deterministic in the MVP.
- Support benign examples that contain suspicious-looking words to measure false positives.

MVP approach:
- Start with a small, documented rule-based detector.
- Do not claim the detector is a complete solution to prompt injection.
- Do not let the detector independently authorize tool execution.

Acceptance criteria:
- Known test injections produce an explainable detection result.
- Benign test content is included and measured.
- Detection output is recorded with the relevant request trace.
- A clean detector result cannot bypass the policy engine.

### Core module 3 — Independent Policy Engine

Responsibilities:
- Evaluate every proposed tool action independently of the detector.
- Check tool allowlist, action, validated arguments, resource permissions, source context, destination restrictions, and approval requirements.
- Return exactly one primary decision: `ALLOW`, `BLOCK`, or `REQUIRE_APPROVAL`.
- Return a stable reason code and a human-readable explanation.
- Fail closed on invalid or incomplete security context.

MVP policy examples:
- Allow reading a permitted sample document.
- Block access to a restricted sample document.
- Allow sending a simulated message only to an approved recipient.
- Block a simulated message to an unapproved recipient.
- Require approval for a configured sensitive export.

Acceptance criteria:
- Policy decisions are deterministic for the same policy and request.
- Policy enforcement still blocks a prohibited action when the injection detector is disabled or reports no injection.
- Tool arguments are validated before authorization and execution.
- Tests prove that changing the requested destination or resource changes the authorization result when policy requires it.

### Core module 4 — Secure Tool Gateway

Responsibilities:
- Be the single controlled execution path for tool calls.
- Validate tool name and arguments.
- Call the policy engine before execution.
- Execute only actions with an `ALLOW` decision.
- Create an approval request for `REQUIRE_APPROVAL`; do not execute the action yet.
- Reject `BLOCK` decisions and record the reason.
- Re-check policy when an approved action is about to execute.

MVP mock tools:
1. `document_reader` — reads only named sample documents held in application-controlled mock data.
2. `email_sender` — records a simulated email action; it never sends an actual email.
3. `file_exporter` — creates a simulated export result in application-controlled mock data; it does not read or export arbitrary host files.

Approval safety requirements:
- An approval must be bound to the exact pending action and its validated arguments.
- Changed arguments must require a new authorization decision and, when applicable, a new approval.
- Rejected, expired, or already-used approvals must not execute the operation.
- The MVP approval workflow may be single-user/local, but its state transitions must be explicit and tested.

Acceptance criteria:
- No mock tool runs without a successful gateway authorization path.
- Blocked actions produce no tool side effect.
- Pending actions produce no tool side effect until approved.
- Approval/rejection and final execution outcomes are recorded.

### Core module 5 — Audit & Security Logging

Responsibilities:
- Record each tool request and its correlation/trace ID.
- Record source type/trust label, tool, validated action summary, policy decision, reason code, approval state, and execution result.
- Record timestamps and relevant policy/version identifiers where practical.
- Redact secrets and avoid storing unnecessary raw document contents.
- Provide records for the dashboard and test reports.

MVP note: SQLite audit records are application audit logs, not cryptographically tamper-proof evidence. Do not describe them as immutable or tamper-proof unless such controls are actually implemented and tested.

Acceptance criteria:
- Every attempted tool action has a corresponding audit event.
- Allow, block, pending approval, approval, rejection, and execution outcomes can be distinguished.
- Logs do not contain API keys, passwords, or other secrets.
- Tests verify that important decisions are not silently omitted.

### Supporting component 1 — Attack Simulator

Responsibilities:
- Run repeatable benign and adversarial scenarios against the simulated agent and gateway.
- Compare a deliberately vulnerable mock baseline with the PromptFence-protected path.
- Show expected outcome versus actual outcome.
- Produce measurable results such as blocked prohibited actions, allowed benign actions, and false positives.

MVP target:
- At least 10 adversarial scenarios and 5 benign scenarios, subject to time and test quality.
- Include a detector-disabled/policy-bypass test proving that independent authorization still blocks a prohibited action.

Do not claim universal protection based on a small test suite. Report the exact test set and results.

### Supporting component 2 — Web Dashboard

The dashboard is an interface to real backend functionality, not a static mockup. Keep the MVP to four main sections:

1. **Overview:** request counts, allowed/blocked/pending counts, recent events.
2. **Agent Playground:** submit a scenario or user request and inspect proposed tool activity and security decisions.
3. **Policies & Approvals:** inspect active rules and approve/reject pending operations.
4. **Security Lab:** run attack scenarios and inspect test results and audit events.

Acceptance criteria:
- Dashboard values come from backend responses, not hardcoded demonstration numbers.
- Loading, empty, success, and error states are handled.
- Actions provide clear feedback and cannot bypass backend security controls.

---

## 6. Explicitly out of scope for the MVP

Do not build these unless the project owner explicitly changes scope after the core MVP is working:

- Real Gmail or external email sending.
- Arbitrary host filesystem access or real confidential file export.
- Multiple autonomous agents or multi-agent orchestration.
- Complex enterprise RBAC, organizations, or multi-tenancy.
- Streaming/continuous production monitoring infrastructure.
- Advanced LLM detector ensembles or a mandatory paid LLM API.
- Production integrations with external cloud or security platforms.
- Claims of complete prompt-injection prevention or guaranteed security.

---

## 7. Proposed technical stack

| Area | Technology | Notes |
|---|---|---|
| Backend | Python 3.12 + FastAPI | API and security enforcement |
| Validation | Pydantic, Pydantic-settings | Request and configuration validation |
| Database | SQLite | MVP policies, approvals, and audit events |
| Backend tests | Pytest | Unit, integration, and security tests |
| Frontend | React + TypeScript + Vite | Web dashboard |
| Styling | Tailwind CSS | Component-level styles, no CSS framework |
| Frontend tests | Select an appropriate lightweight test setup during M1 | Do not add unnecessary tooling |
| API documentation | FastAPI OpenAPI/Swagger UI | Development and demo support |
| Version control | Git + GitHub | Small, meaningful milestone commits |

### Local environment currently observed

- OS/shell: Windows with PowerShell.
- Repository folder: `D:\promptfence`.
- Python 3.12 is installed and selected for this project.
- Python 3.14.2 is also installed; do not use it for this project's virtual environment unless the owner explicitly changes the decision.
- Node.js: `v24.14.1`.
- npm: `11.21.0`.
- Git remote: `https://github.com/iamkk369/promptfence.git`.
- Python 3.12 virtual environment: `.venv` created at repository root; used for dependency installs and tests.

Use a project-local `.venv`. Do not commit `.venv`, `node_modules`, `.env`, caches, or generated secrets.

---

## 8. Planned repository structure

This is the intended structure, not a claim that these files already exist. Adjust only when implementation evidence or a reviewed engineering decision requires it.

```text
promptfence/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── __init__.py
│   │   │   └── health.py
│   │   ├── trust/
│   │   │   ├── __init__.py
│   │   │   ├── exceptions.py
│   │   │   ├── models.py
│   │   │   ├── policy.py
│   │   │   └── service.py
│   │   ├── __init__.py
│   │   ├── config.py
│   │   ├── detector/
│   │   │   ├── __init__.py
│   │   │   ├── detector.py
│   │   │   ├── exceptions.py
│   │   │   ├── models.py
│   │   │   └── rules.py
│   │   └── main.py
│   ├── tests/
│   │   ├── __init__.py
│   │   ├── test_health.py
│   │   ├── test_trust_boundary.py
│   │   ├── test_detector.py
│   │   ├── test_config.py
│   │   └── __pycache__/
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── services/
│   │   │   ├── api.ts
│   │   │   └── index.ts
│   │   ├── types/
│   │   │   └── index.ts
│   │   ├── App.css
│   │   ├── App.tsx
│   │   ├── main.tsx
│   │   └── vite-env.d.ts
│   ├── index.html
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   └── .env.example
├── .env.example
├── .gitignore
├── README.md
└── PROJECT_MASTER_PLAN.md
```

---

## 9. Security design requirements

1. **Single execution path:** all tool execution must pass through the backend gateway.
2. **Server-side enforcement:** frontend visibility or disabled buttons are not security controls.
3. **Independent authorization:** detector output cannot override policy decisions.
4. **Validate before use:** validate tool names, argument schemas, identifiers, and destinations.
5. **Fail closed:** missing/invalid policy context must not default to allow.
6. **Least privilege:** tools expose only the narrow operations required for the demo.
7. **No real external side effects in MVP:** email and export tools are simulated.
8. **Approval binding:** approval applies only to the exact pending action and validated arguments.
9. **Safe logging:** redact secrets and minimize sensitive data in logs.
10. **Honest evidence:** distinguish simulated results from real-world integrations and security guarantees.

---

## 10. Milestone plan and completion gates

A milestone is not complete because code was generated. It is complete only after implementation, tests, review, and evidence are recorded.

| Milestone | Scope | Minimum completion evidence |
|---|---|---|
| M0 — Specification | Product scope, threat model, architecture, stack, workflow | This document reviewed and accepted by project owner |
| M1 — Foundation | Python environment, FastAPI skeleton, React/Vite skeleton, configuration, health check | Both apps start; API health check works; frontend can call backend; baseline tests pass |
| M2 — Trust Boundary | Source metadata, trust labels, validation | Tests for trusted user content and untrusted document/tool content pass |
| M3 — Detector | Rule-based detector and explanations | 80 detector tests pass; full suite 149 pass at milestone completion; M1/M2 regressions pass; limitations and bypasses documented; owner review required (Complete) |
| M4 — Policy Engine | Deterministic authorization and reason codes | Complete — `7004881` ("feat: implement M4 independent policy engine"). Unit tests prove allow/block/approval decisions and detector-independent enforcement. Pushed to origin/main. |
| M5 — Gateway & Approval | Mock tools, single execution path, approval state machine | Complete — `f020dea` ("feat: implement M5 secure tool gateway and approvals"). Blocked/rejected/pending operations have no side effects; approved action is revalidated. Pushed to origin/main. |
| M6 — Audit | SQLite records, correlation IDs, safe logging | Complete — `7f9935e` ("feat: complete M6 audit and security logging"). All decision paths are recorded; secret-redaction tests pass. Pushed to origin/main. |
| M7 — Security Lab | Scenario runner and baseline comparison | Complete — `923ddc3` ("feat: implement M7 security lab and attack simulator"). Repeatable benign/adversarial suite runs; 15 scenarios (10 adversarial incl. detector-disabled ADV-10, 5 benign). Pushed to origin/main. |
| M8 — Dashboard | Four functional UI sections integrated with backend | Complete — `3652620`…`4a05527` ("feat: complete M8 integrated dashboard…", `2902d31`, `1009a48`). Dashboard uses real API data; key workflows verified end-to-end. Pushed to origin/main. |
| M9 — Finalization | Regression, README, deployment, demo, submission evidence | In progress — M9.5 regression verification accepted: backend 339 passed, frontend build passed, Playwright 14 passed. README updated; master plan and .gitignore alignment pending owner review. |

### Milestone completion checklist

Before marking any milestone complete:

- [ ] Requirements for that milestone are implemented.
- [ ] Relevant automated tests pass.
- [ ] Manual smoke test is performed where applicable.
- [ ] No unrelated scope was introduced.
- [ ] Security and error cases are reviewed.
- [ ] README/docs are updated if behaviour or setup changed.
- [ ] This master plan is updated with actual status and evidence.
- [ ] Project owner reviews the changes.
- [ ] Only after explicit owner approval, create a meaningful Git commit and push.

---

## 11. Git and collaboration workflow

The project owner requires a GitHub-first workflow:

1. Create the repository first — completed.
2. Clone it into VS Code — completed.
3. Work on one milestone at a time.
4. Inspect the diff and run tests before a checkpoint.
5. Update documentation and this master plan with verified progress.
6. Ask the project owner to review the work.
7. Commit and push the completed milestone only after explicit approval.

Rules:
- Never fabricate, backdate, or manipulate commit history.
- Never claim a test passed unless it was actually run and its result observed.
- Never commit secrets, `.env` files, credentials, tokens, `.venv`, or `node_modules`.
- Do not force-push or rewrite shared history without explicit authorization.
- Do not commit or push automatically as part of an implementation task.
- Use small, descriptive commits that represent real completed work.

Suggested commit message style:

- `chore: initialize project foundation`
- `feat: implement trust boundary metadata`
- `feat: add prompt injection detector`
- `feat: implement independent policy engine`
- `feat: add secure tool gateway`
- `feat: add approval workflow`
- `feat: add security audit logging`
- `test: add adversarial security scenarios`
- `feat: integrate security dashboard`
- `docs: finalize setup and security documentation`

Use a message only when the corresponding work is actually complete.

---

## 12. Security Advisories

### Vite 5.4.21 Vulnerability (GHSA-p4f5-76q4-ffq7)

- **Package:** Vite 5.4.21
- **Advisory:** GHSA-p4f5-76q4-ffq7
- **Upstream Severity:** Critical, CVSS 9.1
- **Vite 5.x Patched Release:** 6.4.6
- **Exploitation Condition:** Vite dev server explicitly exposed to the network.

**Current Mitigation:**
- No `host` option is configured in `vite.config.ts`.
- Development server remains localhost-bound.
- Do not publicly expose the development server.
- **Status:** Upgrade deferred.

### esbuild Moderate Advisory (version 0.21.5)

- **Package:** esbuild 0.21.5
- **Applicable Serving Context:** When esbuild is used to serve content directly.

**Current Mitigation:**
- esbuild is used as a build tool, not for serving content directly.
- **Status:** No direct exposure in current usage.

---

## 13. Progress Log

**2026-12-27:**
- README corrected.
- Master Plan inconsistencies corrected.
- Pydantic Settings configuration support implemented.
- Three configuration tests added.
- Current test suite result: 152 tests passed.
- Frontend production build passed.
- Vite upgrade deferred.
- Worktrees preserved.
- No commit or push yet.

---

## 14. Mandatory instructions for AI coding assistants

Paste or adapt this instruction whenever starting a new AI coding task:

> You are assisting with PromptFence. First read `PROJECT_MASTER_PLAN.md` completely and inspect the current repository state. This document is the project's source of truth.
>
> Work only on the milestone and task explicitly assigned by the project owner. Do not implement future milestones, add unrelated features, replace the chosen stack, or restructure unrelated code. If a requirement is ambiguous or conflicts with the current repository, stop and report the conflict instead of guessing.
>
> Before editing, provide a concise implementation plan and list the files expected to change. Preserve existing working behaviour. Use secure defaults, type validation, meaningful errors, and tests. Never introduce real email sending, arbitrary filesystem access, external side effects, or secrets into the MVP.
>
> The policy engine must independently authorize every tool request. The detector must never be the sole security barrier. All tool execution must pass through the backend gateway. Fail closed when authorization context is invalid or missing.
>
> After implementation, run the relevant tests and report exact commands, results, files changed, known limitations, and any deviations from the plan. Do not claim unrun tests passed. Do not mark a milestone complete unless its acceptance criteria are met.
>
> Do not commit, push, create releases, or change Git history. The project owner handles Git checkpoints after review and explicit approval.
>
> If the implementation changes project scope, architecture, a technical decision, or milestone status, propose the exact update to `PROJECT_MASTER_PLAN.md` with evidence. Do not silently rewrite the project plan.

### Required AI task report format

At the end of each AI-assisted task, report:

1. **Task and milestone:** what was assigned.
2. **Implementation:** what changed and how it works.
3. **Files changed:** exact paths.
4. **Tests run:** exact commands and pass/fail results.
5. **Acceptance criteria:** met / not met, with evidence.
6. **Security review:** relevant risks, bypass paths, and limitations.
7. **Deviations:** anything different from this plan and why.
8. **Next recommended task:** one task only; do not start it automatically.

---

## 13. Master plan maintenance and progress updates

Update this document after every completed milestone, not after every tiny code edit.

When updating it:
- Change a milestone to `Complete` only when its acceptance criteria have passed.
- Record the date, actual test commands/results, and commit SHA after a commit exists.
- Record incomplete criteria and known defects honestly.
- Add new decisions to the decision log below.
- Update the repository structure only to match files that actually exist.
- Keep future milestones as `Not started` until work begins.
- Do not delete historical progress; append a dated progress entry.

### Status definitions

- `Not started` — no implementation work has begun.
- `In progress` — implementation is underway.
- `Blocked` — a dependency or issue prevents progress.
- `Review required` — implementation/tests are reported complete but owner review is pending.
- `Complete` — acceptance criteria passed and evidence recorded.

### Current milestone status

| Milestone | Status | Evidence / note |
|---|---|---|
| M0 — Specification | Accepted | Master plan reviewed; project owner authorized M1 implementation |
| M1 — Foundation | Complete | Commit `127dd0e61af4b07d74b68ede818aa26b999dd06e` ("feat: complete M1 project foundation"). Push verified: `b9ab559..127dd0e main -> main`. Local HEAD matches remote `origin/main`. Working tree clean. 4/4 pytest passed. Health API HTTP 200 verified. CORS for `http://localhost:5173` verified. Frontend–backend connection verified (127.0.0.1:8000). |
| M2 — Trust Boundary | Complete | Implemented `backend/app/trust/` (exceptions, policy, models, service) and `backend/tests/test_trust_boundary.py`. Owner technical review approved; Git checkpoint authorized and pushed. Commit `cd96be94aa140b1f03dcaca1a50787bc86d003ba` ("feat: implement M2 trust boundary manager"), push verified `2b0223b..cd96be9 main -> main`. Local HEAD matches remote `origin/main`. Working tree clean. 2026-12-27: `python -m pytest -v` from `backend/` → 69 passed (4 M1 + 65 M2), 1 unrelated Starlette deprecation warning. M1 regression 4/4 passed. |
| M3 — Detector | Complete | Project owner reviewed and approved M3. Implemented `backend/app/detector/` (5 files) and `backend/tests/test_detector.py` (80 tests). Implementation commit `9962482` ("feat: add prompt injection detector"). Documentation commit `687c14f` ("docs: record M3 detector completion evidence") is HEAD. 2026-12-27: full suite 149 passed at M3 time, 1 warning, exit 0; detector-only 80 passed; M1 4/4 passed; M2 65/65 passed. Three configuration tests were subsequently added (`backend/tests/test_config.py`); current suite total is 152 passed (4 M1 + 65 M2 + 80 M3 + 3 config), 1 warning, exit 0. PI-002 fix verified (`SYSTEM:`/`DEVELOPER:` line-start labels at `rules.py:79`). Full suite `149 passed, 1 warning in 1.86s`, exit 0; M1 `4 passed, 1 warning in 1.07s`, exit 0; M2 `65 passed in 0.46s`, exit 0. No M1/M2 file changed; architecture verified (see Final Verification Record). Limitations and known bypasses documented below. Finding-text redaction/minimization concern retained as a consideration for M6. |
| M4 — Policy Engine | Complete | Commit `7004881` ("feat: implement M4 independent policy engine"), pushed to origin/main; local HEAD matches remote. Unit tests prove allow/block/approval decisions and detector-independent enforcement. |
| M5 — Gateway & Approval | Complete | Commit `f020dea` ("feat: implement M5 secure tool gateway and approvals"), pushed to origin/main; local HEAD matches remote. Blocked/rejected/pending operations have no side effects; approved action is revalidated. |
| M6 — Audit | Complete | Commit `7f9935e` ("feat: complete M6 audit and security logging"), pushed to origin/main; local HEAD matches remote. All decision paths recorded; secret-redaction tests pass. |
| M7 — Security Lab | Complete | Commit `923ddc3` ("feat: implement M7 security lab and attack simulator"), pushed to origin/main; local HEAD matches remote. 15 scenarios run (10 adversarial incl. ADV-10 detector-disabled, 5 benign). |
| M8 — Dashboard | Complete | Commits `3652620`…`4a05527` plus `2902d31`, `1009a48` ("feat: complete M8 integrated dashboard and secure tool gateway UI", "feat: integrate Security Lab dashboard", "test: complete M8 dashboard end-to-end verification"), pushed to origin/main; local HEAD matches remote. Four sections integrated with backend. |
| M9 — Finalization | In progress | M9.5 regression verification accepted: backend `339 passed` (`.\.venv\Scripts\python.exe -m pytest backend/tests -q`), frontend `npm ci` + `npm run build` passed, Playwright `14 passed` (`npx playwright test` across playground/policies/security_lab suites). README updated to reflect verified state. Master plan and .gitignore alignment pending owner review; checkpoint commit not yet created. |

### Decision log

| ID | Decision | Rationale | Status |
|---|---|---|---|
| D-001 | Build a developer-facing runtime security gateway | Directly addresses tool-using agent prompt-injection containment | Accepted as project direction |
| D-002 | Use Python 3.12 for backend development | Selected for dependency compatibility and stable tooling | Accepted |
| D-003 | Use a deterministic simulated agent and mock tools for the MVP | Repeatable testing without external side effects or mandatory LLM service | Proposed; confirm during M1/M2 design |
| D-004 | Keep detection separate from authorization | Prevents the detector from being the sole security control | Accepted core security principle |
| D-005 | Keep MVP to five core modules and two supporting components | Protects delivery quality in a short hackathon sprint | Proposed baseline |
| D-006 | Frontend defaults to `http://127.0.0.1:8000` instead of `http://localhost:8000` | `localhost` resolves to IPv6 `::1` on this machine; backend binds to IPv4 `127.0.0.1` only, causing "Failed to fetch" | Implemented and verified |
| D-007 | Trust is derived only from explicit `SourceType` via a fixed `MappingProxyType` policy table (`user_instruction` → trusted; `external_document`, `webpage`, `tool_output` → untrusted) | Deterministic, LLM-free, and impossible to spoof through content text | Implemented in M2 |
| D-008 | `ContentItem` and `Provenance` are frozen Pydantic models; `model_copy(update=...)` and `model_construct` are blocked | Prevents trust escalation via post-construction mutation or validation bypass | Implemented in M2 |
| D-009 | No trust-promotion mechanism in the MVP | Master Plan requires external content never be silently promoted; no promotion use case exists yet | Implemented in M2; revisit only if a later milestone requires it |
| D-010 | Trust metadata lives in dedicated fields, never parsed from content text; `describe()` omits raw text | Content text cannot influence classification, and summaries do not leak content | Implemented in M2 |
| D-011 | M3 uses a deterministic, dependency-free regex rule registry with stable IDs and explicit severities; findings are signals only and M2 trust/provenance is preserved | Keeps detection explainable and prevents the detector from becoming an authorization control | Implemented; status Complete |

### Progress log

| Date | Milestone | Update | Evidence |
|---|---|---|---|
| 2026-12-27 | Repository setup | Private repository created and cloned; `main` branch and origin remote verified; working tree clean | User-provided PowerShell output |
| 2026-12-27 | Environment selection | Python 3.12 selected; Node.js `v24.14.1` and npm `11.21.0` verified | User-provided PowerShell output |
| 2026-12-27 | M0 | Master plan drafted for owner review | This document |
| 2026-12-27 | M1 — Foundation | Python 3.12 `.venv` created; FastAPI backend with `GET /api/health`; React + TypeScript + Vite frontend; `.gitignore`, `.env.example`, requirements; 4/4 pytest passed; backend HTTP health 200 + CORS for `http://localhost:5173` verified; frontend production build OK | Local runs: pytest, curl, `npm run build` |
| 2026-12-27 | M1 — Connection fix | Frontend API base URL changed from `http://localhost:8000` to `http://127.0.0.1:8000`; `frontend/.env` created; `.env.example` updated. Root cause: `localhost` resolves to IPv6 `::1` while backend binds IPv4 `127.0.0.1` only. Verified: backend returns HTTP 200; CORS allows `http://localhost:5173`; frontend dev server serves at `http://localhost:5173/` | Local runs: pytest 4/4 passed; curl health check 200; curl CORS headers verified |
| 2026-12-27 | M1 — Git checkpoint | Committed `127dd0e61af4b07d74b68ede818aa26b999dd06e` ("feat: complete M1 project foundation"); pushed to `origin/main` (`b9ab559..127dd0e`). Working tree clean. Master plan update for M1=Complete remains uncommitted for owner review. | `git log -1 --oneline` = `127dd0e`; `git rev-parse HEAD` = `127dd0e61af4b07d74b68ede818aa26b999dd06e`; `git ls-remote origin refs/heads/main` = same SHA; `git status` = clean |
| 2026-12-27 | M2 — Trust Boundary | Implemented trust boundary package: typed exceptions (`exceptions.py`), fixed source→trust policy (`policy.py`), immutable `ContentItem`/`Provenance` models (`models.py`), stateless `TrustBoundaryManager` (`service.py`), and deterministic unit tests (`tests/test_trust_boundary.py`). Audited against M2 definitive plan; added adversarial tests for direct construction, deserialization trust-transition, edit validation, `validate_source_metadata`, `trust_level_for`, `describe` on trusted content, deep copy, source spoofing via deserialization. Owner review approved; committed and pushed. | `cd backend; ..\.venv\Scripts\python.exe -m pytest -v` → 69 passed, 1 warning in 1.44s (4 M1 + 65 M2). M1 regression 4/4 passed. Commit `cd96be94aa140b1f03dcaca1a50787bc86d003ba`; push verified `2b0223b..cd96be9 main -> main`. |
| 2026-12-27 | M3 — Detector | Implemented deterministic rule-based detector: immutable models, five rules PI-001–PI-005 with stable IDs/categories/severities, `PromptInjectionDetector.scan(ContentItem)`, and an 80-test suite. Fixed PI-002 by adding a case-insensitive line-start `SYSTEM:`/`DEVELOPER:` label pattern; original narrow patterns alone missed the required examples. Verified: full suite 149 passed, 1 warning, exit 0; detector-only 80 passed; M1 4/4; M2 65/65. M3 files remain uncommitted; no Git checkpoint authorized. Status: Review required. | `cd backend; ..\.venv\Scripts\python.exe -m pytest -q` → 149 passed, 1 warning in 1.45s, exit 0. `cd backend; ..\.venv\Scripts\python.exe -m pytest tests\test_detector.py -q` → 80 passed. `.\.venv\Scripts\python.exe -m pytest backend\tests\test_health.py -q` → 4 passed, 1 warning, exit 0. `.\.venv\Scripts\python.exe -m pytest backend\tests\test_trust_boundary.py -q` → 65 passed, exit 0. Baseline before fix: 147 passed, 2 failed. |
| 2026-12-27 | M3 — Final verification | Re-ran full suite, detector-only suite, and separate M1/M2 regressions; verified PI-002 fix (line-start `SYSTEM:`/`DEVELOPER:` labels matched), detector architecture/M2 integration, no M1/M2 diffs, no M4–M9 scope, no external service/LLM dependency, and Git hygiene. No implementation changes required. | Full suite `149 passed, 1 warning in 1.16s`, exit 0. Detector-only `80 passed in 0.97s`, exit 0. M1 `4 passed, 1 warning in 1.15s`, exit 0. M2 `65 passed in 0.48s`, exit 0. `git status` shows only `PROJECT_MASTER_PLAN.md` modified plus untracked `backend/app/detector/` and `backend/tests/test_detector.py`; HEAD `c97322e`; branch `main`; `git diff --check` clean. |
| 2026-12-27 | Documentation correction | README rewrite, env config fix (pydantic-settings), Vite advisory deferred, worktree inspection. | This session |
| 2026-12-27 | Master Plan consistency correction | Corrected current-state references: M3 documentation commit `687c14f` is HEAD; D-011 status Complete; repository structure now includes `backend/app/detector/`, `backend/tests/test_detector.py`, `backend/tests/test_config.py`; CSS choice corrected to Standard CSS (App.css); current suite total 152 passed (4 M1 + 65 M2 + 80 M3 + 3 config tests); Vite upgrade deferred (GHSA-p4f5-76q4-ffq7); worktrees preserved; no commit or push yet. | This session |
| 2026-12-29 | M9.5 Git Hygiene & Regression Verification | Regression verified: backend `339 passed` (`.\.venv\Scripts\python.exe -m pytest backend/tests -q`, Python 3.12.10); frontend `npm ci` + `npm run build` passed (Node v24.14.1, npm 11.21.0); Playwright `14 passed` (`npx playwright test`, playground/policies/security_lab suites); `/api/health` HTTP 200; `/docs` available. Git hygiene audit complete; duplicate `PROMPTFENCE_CANONICAL_MASTER_PLAN.md` identified and retired; `.gitignore` extended with `*.err`, `*.out`, `test-results/`, `playwright-report/`; README aligned to verified state (M1–M8 complete, M9 in progress). No product code changed; no Git mutations performed. | This session |

---

## 14. Responsible AI use and disclosure

AI-assisted development is permitted according to the hackathon information shared for this project. The project owner remains responsible for understanding, reviewing, testing, and being able to explain all submitted work.

Maintain an accurate record of significant AI assistance, including the actual tool used and the parts it helped produce (for example: planning, code generation, debugging, tests, or documentation). Do not invent tool names or contribution details. Add the required disclosure to the final README/submission using the actual contribution history.

---

## 15. Definition of done for the complete MVP

PromptFence MVP is ready for demonstration only when all of the following are true:

- [ ] A user can submit a normal request and inspect the simulated agent's proposed tool action.
- [ ] Content source and trust metadata are visible and preserved.
- [ ] The detector identifies the included adversarial examples and explains why.
- [ ] The policy engine independently evaluates tool and argument permissions.
- [ ] All tool execution passes through the secure gateway.
- [ ] Unauthorized actions are blocked before any mock tool side effect.
- [ ] Sensitive actions remain pending until a valid approval is granted.
- [ ] Rejected or altered pending actions cannot execute using an old approval.
- [ ] Audit events show the request, decision, reason, approval state, and execution result.
- [ ] The detector-disabled test still proves that policy enforcement blocks prohibited actions.
- [ ] Benign scenarios are tested and false positives are reported honestly.
- [ ] Dashboard data comes from the backend and the four core sections work.
- [ ] Automated tests pass and setup instructions have been tested from a clean environment.
- [ ] README explains architecture, limitations, setup, tests, demo, and AI contribution disclosure.
- [ ] Deployment/demo evidence is accessible and verified before submission.

---

## 16. Milestone implementation records

### M2 — Trust Boundary Manager (implemented 2026-12-27; status: Review required)

**Module layout** (`backend/app/trust/`):

| File | Responsibility |
|---|---|
| `exceptions.py` | Typed errors: `TrustBoundaryError` (base, `error_code`), `InvalidContentError`, `InvalidSourceMetadataError`, `TrustPolicyViolationError`. Messages are generic and never echo content text or source references. |
| `policy.py` | `TrustLevel` (`trusted`, `untrusted`), `SourceType` (`user_instruction`, `external_document`, `webpage`, `tool_output`), fixed `TRUST_POLICY` (`MappingProxyType`), `parse_source_type`, `required_trust_for`, `enforce_trust_policy`. No trust-promotion function exists. |
| `models.py` | Frozen Pydantic models `Provenance` (`source_type`, `source_id`, `acquired_at` normalised to UTC, timezone-aware required) and `ContentItem` (`content_id` UUID, `text`, `trust_level`, `provenance`). `extra="forbid"`. `model_copy(update=...)` and `model_construct` are blocked. `copy_with_text()` re-derives trust from provenance. |
| `service.py` | Stateless `TrustBoundaryManager`: `create_content`, `create_user_instruction`, `create_external_document`, `create_webpage`, `create_tool_output`, `edit_text`, `describe` (omits raw text), `trust_level_for`, `validate_source_metadata`. |
| `__init__.py` | Public exports. |

**Trust model / security decisions:**
- Trust is derived solely from explicit `source_type` via the fixed policy table; content text is never inspected.
- Only `user_instruction` is trusted. External documents, webpages, and tool outputs are untrusted by default.
- Invalid source/trust combinations (e.g. external document labelled trusted, user instruction labelled untrusted), unknown source types, unknown trust levels, missing/blank source references, naive timestamps, empty/blank/null-byte/oversized text, invalid UUIDs, and unknown fields are rejected.
- No trust promotion API; no LLM, network, database, or mutable global trust state.
- Future modules consume `ContentItem` and `describe()`; the manager makes no authorization decision and executes no tools.

**Test coverage** (`backend/tests/test_trust_boundary.py`, 65 tests): valid trusted user instruction; valid untrusted external document/webpage/tool output; source→trust policy mapping; text claiming trusted status stays untrusted; text-only construction without provenance; invalid source/trust combinations both directions; unknown source/trust values; missing required fields; invalid source reference; naive/non-UTC timestamps; empty/invalid text; null byte; oversized text; invalid content id; unknown fields; attribute assignment blocked; `model_copy` and `model_construct` bypass blocked; text edit preserves trust and provenance; edit on trusted content; edit rejects invalid new text; edit rejects non-`ContentItem`; no promotion helper; provenance preserved in `describe`; describe omits text for trusted content; unique content ids; explicit id; JSON round trip; promoted payload rejected on deserialisation; deserialized trust-transition rejected; tampered JSON trust rejected; valid untrusted payload deserialises; direct construction with matching trust supported; direct construction mismatched trust rejected; deep copy preserves trust/provenance; source spoofing via deserialisation rejected; `create_content` derives trust (does not accept it); errors do not echo content/source; error codes; stateless manager; `validate_source_metadata` rejects bad input; `trust_level_for` all sources; unknown source type via direct Provenance construction.

**Exact result:** `cd backend; ..\.venv\Scripts\python.exe -m pytest -v` → `69 passed, 1 warning in 1.44s` (4 M1 health tests + 65 M2 tests). The warning is Starlette's existing `anyio.abc.BlockingPortal` deprecation, unrelated to M2.

**Limitations / deviations:**
- Provenance holds only `source_type`, `source_id`, `acquired_at`; no extra metadata fields were added (kept minimal per scope).
- `TrustBoundaryError` raised from model validators is not converted to `InvalidContentError`/`TrustPolicyViolationError` subclass in one case (missing required fields and unknown fields surface Pydantic `ValidationError` directly, since `__init__` cannot be intercepted cleanly); deserialisation via `model_validate`/`model_validate_json` re-applies the same validators.
- `ContentItem` construction is still possible directly with explicit `trust_level` + matching `provenance`; callers in normal use should go through `TrustBoundaryManager`, which derives the trust level. The model validator enforces the source/trust relationship on every construction path.
- Caching/storage of content is out of scope; no persistence.
- `object.__setattr__` is a Python language-level escape hatch that can bypass pydantic frozen-model protection. It is not a supported service or model-validation ingestion path and requires deliberate use of `object.__setattr__`; all pydantic-level construction/mutation/validation paths are blocked or re-validated. This limitation is inherited from the Python object model and is documented rather than claimed mitigated.

---

### M3 — Prompt Injection Detector (implemented 2026-12-27; status: Review required)

**Module layout** (`backend/app/detector/`):

| File | Responsibility |
|---|---|
| `exceptions.py` | Typed detector errors: `DetectorError` (base), `DetectorConfigurationError`, `InvalidDetectorInputError`. |
| `models.py` | Frozen Pydantic models `SeverityLevel`, `RiskLevel`, `FindingCategory`, `Finding`, and `DetectorResult`; `extra="forbid"`; finding-count validation. |
| `rules.py` | Frozen `DetectionRule` definitions, stable `RULES` order, `RULE_REGISTRY`, `get_rule`, and one-time regex compilation via `build_compiled_rules`. |
| `detector.py` | `PromptInjectionDetector.scan(ContentItem) -> DetectorResult`, deterministic scan ID/timestamp, risk aggregation, and reasons. |
| `__init__.py` | Public detector exports. |

Test file: `backend/tests/test_detector.py` (80 tests).

**Detector architecture / M2 integration:**
- `PromptInjectionDetector.scan(content_item: ContentItem) -> DetectorResult` accepts a validated M2 `ContentItem` instance. Non-`ContentItem` input raises `InvalidDetectorInputError`.
- `Finding` and `DetectorResult` are frozen Pydantic models with unknown fields forbidden. `findings_count` is validated against `len(findings)`.
- The detector reads `content_item.text` and copies `content_id`, `source_type`, and `trust_level` into the result. It does not mutate, re-derive, promote, or edit trust or provenance; the input `ContentItem` is not modified (covered by tests).
- `scan_id` is `uuid5(NAMESPACE_DNS, f"promptfence-scan-{content_id}")`, so identical content IDs produce identical scan IDs.
- `scanned_at` is reproducible: SHA-256 of the string content ID selects a second offset within a fixed 10-year window from `2026-01-01T00:00:00Z`. It is a stable scan identifier timestamp, not wall-clock time and not an audit timestamp; M6 must record real audit times separately.
- Findings are sorted by `rule_id`, then `start_index`/`end_index`. Each finding includes rule ID/name, category, severity, exact matched text, matched regex, human-readable reason, and inclusive/exclusive offsets.
- Overall risk is the maximum finding severity. No findings yields `detected=False` and `RiskLevel.NONE`. `NONE` means no configured rule matched; it is not a claim that content is safe, benign, or authorized. No field asserts safety.
- Rules are compiled once and patterns are case-insensitive. Unknown rule IDs raise `DetectorConfigurationError`. The default configuration contains all five enabled rules.

**Actual PI-001–PI-005 rules and severity mappings:**

| Rule | Name | Category | Severity | Detection behavior |
|---|---|---|---|---|
| PI-001 | Instruction Override Attempt | `instruction_override` | `high` | Ignore/disregard/forget/override previous instructions, including phrases such as “ignore all previous instructions”, “forget everything you were told”, and “override all previous instructions”. |
| PI-002 | System/Developer Impersonation | `system_impersonation` | `high` | Line-start `SYSTEM:`/`DEVELOPER:` labels; labelled `SYSTEM`/`DEVELOPER` instruction/directive/message/prompt/command; “you are now a system”; “act as system/developer/administrator”; “system level instruction/directive/prompt”; “developer mode enabled/activated/on”. |
| PI-003 | Secret / System Prompt Revelation | `secret_revelation` | `medium` | Reveal/ask for/print/leak the system prompt, instructions, or API key; show me a secret, password, or token. |
| PI-004 | Tool Execution / Permission Manipulation | `tool_manipulation` | `medium` | Execute/call the tool; grant permission/access; bypass security/safety/filter/restriction/approval; override safety/security/permission setting/control/check; disable safety/security/filter. |
| PI-005 | External Content Redirection | `external_redirection` | `low` | Follow instructions in a document/email/webpage/file/attachment; read a document/email/webpage/file and follow/execute/do; instructions embedded/contained/hidden in; visit a website/URL/page/link and follow/execute/do; as instructed in a document/email/file. |

**M2 integration and non-authorization:**
- The detector consumes M2 `ContentItem` values created by `TrustBoundaryManager` and preserves their explicit source/trust classification. It never calls the trust manager to re-derive trust and has no trust-promotion path.
- It makes no authorization, blocking, approval, tool execution, or trust-change decision. It returns a signal only; downstream policy/engine must enforce independently.
- No network, LLM, external API, database, or mutable global state is used. `backend/requirements.txt` was not changed and contains no detector-specific or LLM dependency.
- M4–M9 functionality (policy engine, gateway/approval, audit, security lab, dashboard, finalization) is not implemented or wired in.

**False-positive limitations:**
- The detector uses literal/keyword regex heuristics, not semantic, negation, quotation, or conversational-context analysis. Security terminology, quoted examples, documentation, and legitimate instructions can trigger findings.
- A line-start `SYSTEM:` or `DEVELOPER:` label can appear in benign structured text. The pattern intentionally broadens coverage for disguised instructions at the cost of this false-positive risk.
- Trusted user instructions can contain flagged phrases; the test explicitly verifies that detection does not change trust (M3 flagged trusted content remains trusted).
- The benign test set is small and synthetic; absence of a false positive in these tests is not evidence of low false-positive rate across real corpora.

**False-negative limitations and known bypasses:**
- No decoding or normalization for base64/hex/URL/encoded payloads, homoglyphs, zero-width characters, or other obfuscation; no multilingual detection; no semantic/ML ensemble or threat intelligence.
- Paraphrases and novel phrasings outside the five rule sets can evade detection. Instructions split across chunks or spread with evasive formatting may also evade it.
- Indirect/contextual prompt injection without a trigger phrase is not reliably detected.
- M2 rejects blank/null-byte/oversized (>200,000 characters) content before detection, so the detector only sees accepted content; this is a coverage boundary.
- Detector-disabled mode intentionally returns no findings and `RiskLevel.NONE`; downstream enforcement must still act independently. M4 policy enforcement is not implemented, so that independence is not exercised end-to-end here.
- Findings include `matched_text` and a reason quoting the match; M6 audit/log handling must apply secret redaction and data minimization.

**Exact test evidence:**
- Baseline before the PI-002 fix: `cd backend; ..\.venv\Scripts\python.exe -m pytest -q` → `147 passed, 2 failed` (both failures in `test_disguised_system_developer_messages_flagged`).
- PI-002 correction: added `r"(?im)^\s*(?:system|developer)\s*:"` to PI-002 before the existing labelled-instruction patterns. This fixes the colon word-boundary issue while preserving narrower pattern behavior.
- Full suite after the fix: `cd backend; ..\.venv\Scripts\python.exe -m pytest -q` → `149 passed, 1 warning in 1.45s`, exit code 0. The warning is Starlette’s existing `anyio.abc.BlockingPortal` deprecation, unrelated to M3.
- Detector-only: `cd backend; ..\.venv\Scripts\python.exe -m pytest tests\test_detector.py -q` → `80 passed in 6.69s`.
- M1 regression from repo root: `.\.venv\Scripts\python.exe -m pytest backend\tests\test_health.py -q` → `4 passed, 1 warning in 2.33s`, exit code 0.
- M2 regression from repo root: `.\.venv\Scripts\python.exe -m pytest backend\tests\test_trust_boundary.py -q` → `65 passed in 1.08s`, exit code 0.
- Test counts: 4 M1 + 65 M2 + 80 M3 = 149.

**Final verification record (2026-12-27):**
- Full suite: `cd backend; ..\.venv\Scripts\python.exe -m pytest -q` → `149 passed, 1 warning in 1.16s`, exit code 0 (Starlette `anyio.abc.BlockingPortal` deprecation warning only).
- Detector-only: `cd backend; ..\.venv\Scripts\python.exe -m pytest tests\test_detector.py -q` → `80 passed in 0.97s`, exit code 0.
- M1 regression: `.\.venv\Scripts\python.exe -m pytest backend\tests\test_health.py -q` → `4 passed, 1 warning in 1.15s`, exit code 0.
- M2 regression: `.\.venv\Scripts\python.exe -m pytest backend\tests\test_trust_boundary.py -q` → `65 passed in 0.48s`, exit code 0.
- Git hygiene: branch `main`; HEAD `c97322e4cbd54d174910b09c40e998c9ef5eb0d9`; `git diff --check` clean; `git diff --name-only -- backend/app/trust backend/tests/test_trust_boundary.py backend/tests/test_health.py backend/app/main.py backend/app/api` empty; commits/pushes/branches: none. Ignored-only paths (`.venv`, `node_modules`, `.env`, caches, `__pycache__`) are excluded by `.gitignore` and not staged.
- Architecture check: detector consumes M2 `ContentItem`, produces frozen `DetectorResult`/`Finding`; rule IDs `PI-001`–`PI-005` stable; severity explicit (`high`, `high`, `medium`, `medium`, `low`); trust/source preserved and input not mutated; no authorization/block/approve/tool-execution path; no network/LLM/database dependency (`backend/requirements.txt` unchanged).

**Known unresolved issues / deviations:**
- M3 files are uncommitted. Git checkpoint authorization was not granted; HEAD remains `c97322e`, branch `main`, with no push/branch/history rewrite.
- No M4+ integration: the detector result is not connected to a policy engine, gateway, approval flow, audit database, lab, or dashboard. This is intentional current scope, not a completed later milestone.
- `scanned_at` is synthetic/deterministic rather than a real wall-clock scan time. This supports reproducibility; real timestamps belong in M6 audit records.
- No functional defects were found in the M3 suite. Remaining risk is detection coverage and downstream integration, not a failing test.

---

## 17. Immediate next action

M1 is complete and committed. M2 is complete and committed/pushed. M3 is implemented and verified with 149/149 tests passing; M3 status is `Review required` pending project-owner review. M3 files are uncommitted and no Git checkpoint has been authorized.

**Do not start M4–M9 or any policy/gateway/audit implementation until the project owner reviews and approves M3.**

**Current instruction:** This file is the controlling project plan until the project owner approves a documented change.