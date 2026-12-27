# PromptFence

Runtime security gateway for tool-using AI agents.

HLT-SEC-43 — Prompt-injection containment for AI tools.

## Current implementation status

Implemented:
- M1: FastAPI + React/TypeScript foundation.
- M2: Trust Boundary Manager.
- M3: Deterministic Prompt Injection Detector with PI-001–PI-005.

Not yet implemented:
- M4: Independent Policy Engine.
- M5: Secure Tool Gateway and Approval.
- M6: Audit logging.
- M7: Security Lab.
- M8: Integrated Dashboard.
- M9: Finalization.

## Architecture

- Frontend: React + TypeScript + Vite (dev server bound to localhost).
- Backend: FastAPI (Python 3.12), Pydantic validation.
- Trust Boundary Manager (`backend/app/trust`): source metadata and trust labels.
- Prompt Injection Detector (`backend/app/detector`): deterministic regex rules PI-001–PI-005.
- No authorization enforcement or real tool execution exists yet.

## Setup

Python 3.12 required.

Backend:
```
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

Frontend:
```
cd frontend
npm ci
npm run dev
```

URLs: backend http://127.0.0.1:8000, frontend http://localhost:5173. CORS assumes localhost frontend origin.

Frontend env: see `frontend/.env.example`.

## Testing

Backend full suite:
```
.\.venv\Scripts\python.exe -m pytest backend\tests -q
```
M1 health tests:
```
.\.venv\Scripts\python.exe -m pytest backend\tests\test_health.py -q
```
M2 trust-boundary tests:
```
.\.venv\Scripts\python.exe -m pytest backend\tests\test_trust_boundary.py -q
```
M3 detector tests:
```
.\.venv\Scripts\python.exe -m pytest backend\tests\test_detector.py -q
```
Frontend build/typecheck:
```
cd frontend; npm run build
```

## Security limitations

- Regex detector is heuristic; bypasses exist (obfuscation, paraphrase, multilingual).
- M2 source-type metadata is not source authentication or RBAC.
- Detector output is not an authorization decision.
- No independent policy engine or gateway exists yet.
- No real email, arbitrary filesystem access, or production tool execution.
- `object.__setattr__` can bypass frozen-model protection at Python level.

## AI contribution disclosure

AI-assisted planning, coding, debugging, and testing were used during development. Tool names and exact contribution details should be verified by the owner before submission.
