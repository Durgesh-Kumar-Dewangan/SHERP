# SHERP: Self-Healing ERP Incident Response Platform

Backend (FastAPI + SQLAlchemy) for incident intake, log intelligence, evidence-grounded root cause analysis, allowlisted remediation with human approval, a simulated ERP executor, recovery verification and audit. Free stack: local Ollama by default, optional BYOK fallback.

## Run
```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scripts/gen_scenarios.py          # regenerate 60 synthetic scenarios
pytest -q                                # 44 API tests + evaluation
uvicorn app.main:app --reload            # docs at http://localhost:8000/docs
```
**Deploy online (Vercel + Supabase):** see DEPLOY.md.

**Dashboard:** with the server running, open http://localhost:8000/ (served by the API from `public/`, no build step). Use the “Acting as” selector (Viewer / Operator / Approver / Admin, or a custom token) to switch roles.

Docker + PostgreSQL: `cp .env.example .env && docker compose up --build`.

Dev tokens (only when `API_TOKENS` is unset and `APP_ENV` is not production): `dev-viewer`, `dev-operator`, `dev-approver`, `dev-admin`. Send as `Authorization: Bearer <token>`.

## Role-based dashboard
The home screen adapts to the role selected under “Acting as”:
| Role | Home screen | Can do |
|---|---|---|
| Viewer | Monitor mode, read-only | Browse incidents, services, audit |
| Operator | Respond mode: simulate, attention queue | Create, investigate, run safe actions |
| Approver | Approve mode: approval queue with Approve/Reject | Decide sensitive actions, roll back |
| Admin | Administer mode: simulator, AI providers, queue | Everything, plus provider settings |
Buttons a role cannot use are disabled, and the API enforces the same rules.

## Using the dashboard (about 60 seconds)
1. Overview, then **Simulate incident** (pick a failure type). An incident with realistic logs is created and the matching fault is injected into the simulator.
2. Press **Auto-respond**. The platform gathers evidence, classifies, finds the root cause, plans, runs low-risk actions, and stops at sensitive ones.
3. Switch “Acting as” to **Approver** (a different person from the requester), open Approvals, press **Approve**. The action runs and recovery is verified automatically.
4. **Workflow Studio** shows each of the 11 stages with live status from the backend. Click a node for Details, Input, Output, Logs and Configuration, and run that single step.
5. Download JSON, CSV or PDF reports from the incident page. Admin: Services & Simulator to inject faults, AI Provider Settings for Ollama and optional BYOK.

## Demo (curl)
```bash
H='-H "Authorization: Bearer dev-operator"'
# create incident with logs -> analyse -> classify -> root-cause -> remediation-plan -> execute (202, waits) -> approve as dev-approver -> verify
```
Inject a simulated fault first: `POST /api/v1/simulator/inject {"service":"purchase-order","pattern":"db_pool"}` (admin).

## Safety model
Actions are classed readonly / low / sensitive / prohibited. Only registered actions exist; nothing runs shell or arbitrary code. Sensitive actions pause until an approver (different from the requester) decides. Executions are idempotent, retried up to 3 times on transient errors, store before/after state, and sensitive ones can be rolled back. Incidents become `resolved` only through verification against simulator health.

## Local AI and BYOK
Order: Ollama -> BYOK fallback (only if you saved a key, enabled it, and ticked cost consent) -> deterministic Python. LLM text is kept only if it cites existing log records (`[L12]`); otherwise it is discarded. Keys are Fernet-encrypted in their own table, masked everywhere, never logged or returned. Set `ENCRYPTION_KEY` in `.env` (generation command in `.env.example`). Third-party providers bill your own account.

## Endpoints
Health `GET /health`. Incidents `POST/GET /incidents`, `GET/PATCH /incidents/{id}`, `GET/POST /incidents/{id}/logs`. Investigation `POST /incidents/{id}/analyse|classify|root-cause`, `GET /incidents/{id}/evidence|analysis`. Knowledge `POST /knowledge/documents`, `GET /knowledge/search`, `GET /runbooks`, `GET /services`. Remediation `POST /incidents/{id}/remediation-plan`, `GET /incidents/{id}/remediation`, `POST /remediation/{id}/execute|rollback`. Approvals `GET /approvals/pending`, `GET /approvals`, `POST /approvals/{id}/decision`. Verification `POST /incidents/{id}/verify`, `GET /incidents/{id}/recovery`. Audit `GET /incidents/{id}/audit`, `GET /audit`, `GET /stats`, `GET /incidents/{id}/report?format=json|csv|pdf`. Simulator `GET /simulator/state`, `POST /simulator/inject|transient/{n}|reset`. AI `GET /ai/providers`, `GET/POST /ai/settings`, `POST /ai/providers/test`, `DELETE /ai/credentials/{id}`. All under `/api/v1`.

## Evaluation (measured by `tests/test_eval.py`, 60 synthetic scenarios, 12 with decoy error lines)
| Metric | Result |
|---|---|
| Classification accuracy | 100.0% |
| Root cause top-1 / top-3 | 100.0% / 100.0% |
| Top-1 on decoy scenarios | 100.0% |
| False remediation rate | 0.0% |
| Simulated recovery (all / fixable) | 90.0% / 100.0% |
| Avg analysis time | 0.032 ms |
| API GET latency (avg / p95) | 4.26 ms / 4.92 ms |

Caveat: scenarios share the engine's pattern vocabulary, so these numbers show regression coverage, not real-world accuracy. Network faults are deliberately unfixable (escalate only), which is why overall recovery is 90%.
