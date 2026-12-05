# Hosted-mode simulation (no Vercel or Supabase account needed)
Needs: pip install pgserver playwright psycopg2-binary httpx && python -m playwright install chromium
- api_sim.py      boots the Vercel entrypoint (api/index.py) with every write into the deployment tree blocked, against a real PostgreSQL built from supabase/schema.sql, with a mock Supabase Auth server. 15 API checks.
- browser_sim.py  drives the UI in a real browser: sign up, use, isolation between two users, BYOK, sign out, token refresh. 16 checks.
The AI preset check that uses a custom base URL needs DNS; with no internet it reports 'host cannot be resolved', which the script accepts.
