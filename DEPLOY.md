# Deploy SHERP on Vercel + Supabase

SHERP = static UI (`public/`) + one Python function (`api/index.py`) + Supabase (Postgres and email sign-in).
Everyone who signs up gets a **private workspace**: their own incidents, simulator and AI keys.
Nothing here needs a paid AI key. Users bring their own (BYOK), or use the built-in analysis.

## 1. Supabase (free tier)
1. Create a project. **Authentication > Providers**: keep Email on. For a quick demo you can switch off "Confirm email" so sign-up logs in immediately; otherwise users confirm by email first.
2. **SQL Editor**: paste `supabase/schema.sql` and run it. It creates 12 tables and turns on row level security with no policies, so the public anon key cannot read your data.
3. **Project Settings > Database > Connection string**: copy the **Transaction pooler** string (port 6543). URL-encode special characters in the password.
4. **Project Settings > API**: copy the Project URL and the `anon public` key. Never use the `service_role` key anywhere in this project.

## 2. Encryption key
`SECRET_KEY` and `ADMIN_PASSWORD` are not used by this application. Supabase handles account passwords; never put an account password in an environment variable.

The optional `ENCRYPTION_KEY` is a Fernet key used to encrypt user-supplied AI provider keys. Generate a unique key using `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` and add it in the project's Vercel environment variables. Do not share or commit it. Without it, the built-in analysis still works, but storing provider keys is disabled. If you lose or change it, users must re-enter saved keys.

## 3. Vercel
Push this repo to GitHub, then Vercel > Add New > Project > import it. Framework preset **Other**, root directory = repo root. Add these environment variables:

| Variable | Value |
|---|---|
| `DATABASE_URL` | pooled Supabase string from step 1.3 |
| `SUPABASE_URL` | Project URL |
| `SUPABASE_ANON_KEY` | anon public key |
| `ENCRYPTION_KEY` | key from step 2 |
| `AUTO_MIGRATE` | `0` (you already ran schema.sql) |
| `APP_ENV` | `production` |

Deploy, open the URL, create an account, press **Simulate incident**, then **Auto-respond**.
Optional: `DEFAULT_ROLE` (default `admin` inside the user's own workspace), `SELF_APPROVAL` (default `true` with sign-in), `LLM_TIMEOUT` (default 20 s when hosted).

## 4. How users add a free or paid key
AI Provider Settings > Quick setup > pick Groq, OpenRouter, Google Gemini, OpenAI or Anthropic > paste key > tick the cost box > Save > Test. The key is encrypted in the database, shown only as `••••1234`, used only for that user's own analyses, and the app works fully without it.

## What was verified, and what was not
Verified locally (see `backend/tests_ui/hosted_sim`): the Vercel entrypoint boots with writes into the deployment tree blocked; schema.sql builds on real PostgreSQL; all 44 backend tests pass on SQLite and on PostgreSQL; row level security is on for every table; two users cannot see each other's incidents, simulator, approvals, audit or keys; sign-up, sign-in, sign-out and token refresh work in a real browser against a mock Supabase Auth server.
**Not verified:** an actual Vercel deployment, the real Supabase Auth service, real provider calls (no internet here), and Vercel's Python runtime limits. Expect to fix small first-deploy issues; the most likely are a wrong `DATABASE_URL`, and `maxDuration` in `vercel.json` (30 s) exceeding your plan's limit.

## Known limits
- No rate limiting. A public URL can be abused to create many incidents; use Supabase email confirmation and Vercel's firewall, and consider a cap.
- Provider URLs are checked against private/internal addresses when saved and again on each call. A DNS rebinding race between that check and the connection is a theoretical gap.
- Local Ollama cannot work on a hosted server (it can't reach your computer). Run SHERP locally for Ollama.
- No account deletion or data export yet.
- Supabase free projects may pause after inactivity; check Supabase's current policy.

## Troubleshooting
- `503 Database unavailable`: check `DATABASE_URL` (pooled string, password encoded, schema.sql applied).
- Saving a key says `ENCRYPTION_KEY is not configured`: add it in Vercel and redeploy.
- Sign-in works but the app shows signed out: `SUPABASE_URL` and `SUPABASE_ANON_KEY` must belong to the same project.
