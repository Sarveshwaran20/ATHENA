# Athena Live Security Guard (PS-CYB-02 Backend)

Django + Django REST Framework security gatekeeper backend for AI assistants and tools.

## Reserved Model Directories

These directories contain only `.gitkeep` so trained models can be connected via environment variables without modifying core security logic:

- `ai_integration/` (`GUARD_AI_DETECTOR_PATH`)
- `llm/` (`GUARD_LLM_PATH`)
- `honeypot/` (`GUARD_HONEYPOT_PATH`)

See `guard/adapters/README.md` for exact input/output schemas. If any model is unconfigured, errors, or times out, the backend runs deterministically using rule-based detection and fail-safe policies.

## Quick Start

```powershell
# From C:\Users\Admin\Downloads\backend
.\venv\Scripts\python.exe -m pip install -r .\project\requirements.txt
copy .\project\.env.example .\project\.env
.\venv\Scripts\python.exe .\project\manage.py migrate
.\venv\Scripts\python.exe .\project\manage.py runserver 127.0.0.1:8001
```

## Run Tests

```powershell
.\venv\Scripts\python.exe .\project\manage.py test guard -v 2
.\venv\Scripts\python.exe .\project\manage.py check
```

## Key API Endpoints

- `POST /api/auth/register/` & `POST /api/auth/token/`
- `GET /api/health/`
- `GET/POST /api/tools/`
- `GET/POST /api/scans/` (raw text, URL with SSRF defense, `.eml`, `.pdf`, `.docx`, `.txt`, `.html`, `.md`, `.csv`, `.xlsx`, `.pptx`)
- `POST /api/actions/evaluate/`
- `GET /api/approvals/` & `POST /api/approvals/<id>/decide/`
- `GET /api/incidents/` & `GET /api/incidents/<id>/timeline/`
- `GET /api/alerts/` & `GET /api/alerts/stream/` (SSE)
- `GET /api/honeypot/canaries/`, `GET /api/honeypot/outbox/`, `GET/POST /api/decoy/canary/<token>/`, `POST /api/decoy/verify/`
- `GET /api/audit/verify/`
- `GET /api/schema/`, `GET /api/docs/`, `GET /api/redoc/`
