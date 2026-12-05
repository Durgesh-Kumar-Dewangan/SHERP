# SHERP progress
## Done (backend, Phases 2-9)
- FastAPI app, 13 SQLAlchemy tables (JSONB on PostgreSQL), structured request logging, health check
- Incident intake, log parsing (text, JSON, stack traces), severity rules with stored reasons
- Classification, root cause analysis with documented confidence formula, grounding check on LLM text
- Knowledge base with versions and keyword search; evidence linking
- Planner, risk classes, approvals with separation of duties, idempotent executor, retries, rollback, verification
- Ollama + OpenAI-compatible/Anthropic/Gemini adapters, encrypted key storage, fallback routing
- JSON/CSV/PDF reports, stats, 60 synthetic scenarios, evaluation, 24 API tests + 2 evaluation tests
## Dashboard (Phase 10, delivered as a single file at backend/static/index.html)
- Served by FastAPI at `/`; every screen reads and writes the real API (no hardcoded stats)
- Control centre: simulate incident, one-click Auto-respond, next-step button, per-node actions in Workflow Studio
- Role switcher with gated buttons, approvals with separation of duties, reports download, simulator and AI provider controls
- Verified end to end in headless Chromium: simulate, auto-respond, pause, approve as another user, verify, no JS errors. Found and fixed two bugs this way (icon CSS scope, repeat auto-respond)
- Role-aware home screens (viewer, operator, approver, admin), role chip, nav gating, visual polish; verified in headless Chromium for all four roles
## Full UI verification (headless Chromium, fresh unzip)
42 checks pass: all 8 routes, simulate, auto-respond, 11 studio nodes x 5 tabs, zoom/fit/drag/pan, reject, approve, rollback, role gating, search/filter/sort, KB search, simulator inject/reset, BYOK save/mask/test/remove, JSON/CSV/PDF downloads, dark theme, sidebar collapse, mobile and tablet overflow.
Bugs found and fixed by this pass: (1) Save on AI settings and Inject on Services re-rendered the page before reading the form, so they sent empty values while reporting success; (2) form input was lost after a rejected save; (3) dark mode: unreadable notice and studio node text; (4) studio kept the wide-screen zoom after a resize.
## Visual system v2 (SHERP look)
Monochrome + lime (#c8f43a) in light and dark, Inter type, pill buttons, soft gray cards, halftone dot textures (hero bubbles, dotted wordmark footer), black sidebar with lime active state, neutral workflow nodes with icon chips. Re-verified: 42 browser checks pass in both themes.
## Hosted mode (Vercel + Supabase)
- Per-user workspaces (owner on incidents, audit, knowledge, AI settings and keys, simulator state); Supabase email sign-in verified through the Auth server; sign-in screen in the UI
- Simulator state persisted in the database; lazy init; NullPool; RLS enabled on all tables; supabase/schema.sql generated
- SSRF guard on provider URLs; no local Ollama when hosted; ENCRYPTION_KEY required when hosted; free-tier provider presets
- 44 tests on SQLite and PostgreSQL; tests proven able to fail by mutation (found and fixed one weak key-privacy test)
- Not verified: a real Vercel deploy and the real Supabase Auth service (see DEPLOY.md)
## Not done yet
- Alembic migrations (tables created with create_all)
- Users/roles tables (tokens come from environment for now), service registry/dependency tables (static dict + simulator)
- Semantic search (sentence-transformers/FAISS), OpenTelemetry
- Optional port of the dashboard to React/Vite/TypeScript (the current dashboard is one HTML file served by the API)
- Dashboard lacks a minimap, an in-UI new-incident form, and automated frontend tests (checked by a manual Playwright run)
- Frontend integration tests, real Ollama run (tests mock the provider layer)
