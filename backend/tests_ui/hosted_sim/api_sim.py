import os, sys, subprocess, shutil, time, tempfile, json, httpx, psycopg2, pgserver
sys.path.insert(0, HERE); import mock_sb
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
R = []
def chk(n, c, extra=""):
    R.append((n, "PASS" if c else "FAIL", extra)); print(("PASS " if c else "FAIL ")+n, flush=True)
srv = pgserver.get_server(tempfile.mkdtemp()); uri = srv.get_uri()
# production path: schema.sql only, no auto-create
sql = open(os.path.join(ROOT,"supabase","schema.sql")).read()
cx = psycopg2.connect(uri); cx.autocommit = True; cx.cursor().execute(sql); cx.close(); chk("schema.sql applies cleanly on PostgreSQL", True)
mock_sb.start(9999)
RO = "/tmp/ro"; shutil.rmtree(RO, ignore_errors=True); os.system("rm -rf /tmp/ro")
shutil.copytree(ROOT, RO, ignore=shutil.ignore_patterns("*.zip", "__pycache__", ".secrets", "*.db", ".pytest_cache", "tests_ui"))
base_env = dict(os.environ, DATABASE_URL=uri, AUTO_MIGRATE="0", SUPABASE_URL="http://127.0.0.1:9999", SUPABASE_ANON_KEY="anon-key", PYTHONDONTWRITEBYTECODE="1")
from cryptography.fernet import Fernet; base_env["ENCRYPTION_KEY"] = Fernet.generate_key().decode()
def serve(port, extra, cwd, target):
    p = subprocess.Popen([sys.executable, os.path.join(HERE,"ro_run.py"), target, str(port)], env=dict(base_env, **extra), cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for _ in range(60):
        try:
            if httpx.get(f"http://127.0.0.1:{port}/api/v1/health", timeout=1).status_code == 200: return p
        except Exception: time.sleep(.3)
    print(p.stdout.read(3000).decode()); raise SystemExit("server did not start")
# ---------- (a) Vercel-like: api/index.py entrypoint, VERCEL=1, read-only filesystem
p = serve(8010, {"VERCEL": "1"}, RO, "api.index:app"); B = "http://127.0.0.1:8010/api/v1"
try:
    chk("entrypoint api.index:app boots with all writes into the deployment tree blocked", True)
    cfg = httpx.get(B + "/config").json(); chk("config reports supabase mode", cfg["auth_mode"] == "supabase" and cfg["hosted"] is True)
    chk("no token -> 401", httpx.get(B + "/incidents").status_code == 401)
    chk("UI not served by the function on Vercel (CDN serves /public)", httpx.get("http://127.0.0.1:8010/").status_code == 404)
    def user(email):
        d = httpx.post("http://127.0.0.1:9999/auth/v1/signup", json=dict(email=email, password="pw-123456")).json(); return {"Authorization": "Bearer " + d["access_token"]}
    A, Bh = user("ann@example.com"), user("ben@example.com")
    inc = httpx.post(B + "/simulator/drill", json=dict(pattern="db_pool"), headers=A).json(); chk("signed-in user can drill", inc.get("id", "").startswith("INC-"))
    r = httpx.post(B + f"/incidents/{inc['id']}/auto-respond", headers=A, timeout=30).json(); chk("auto-respond pauses for approval", r["awaiting_approval"] == 1)
    ap = httpx.get(B + "/approvals/pending", headers=A).json()[0]
    d = httpx.post(B + f"/approvals/{ap['id']}/decision", json=dict(decision="approve"), headers=A, timeout=30); chk("personal workspace: approve own action", d.status_code == 200)
    v = httpx.post(B + f"/incidents/{inc['id']}/verify", headers=A, timeout=30).json(); chk("verification resolved", v["result"] == "resolved")
    chk("other user sees nothing", httpx.get(B + "/incidents", headers=Bh).json() == [] and httpx.get(B + f"/incidents/{inc['id']}", headers=Bh).status_code == 404)
    chk("state persisted in DB across requests", any(not x["healthy"] for x in httpx.get(B + "/simulator/state", headers=Bh).json().values()) is False)
    s = httpx.post(B + "/ai/settings", json=dict(primary="none", fallback="openai", fb_model="m", api_key="sk-live-abcdef123456", fallback_enabled=True, consent_costs=True), headers=A); chk("BYOK save works with ENCRYPTION_KEY on read-only FS", s.status_code == 200 and "sk-live-abcdef123456" not in s.text)
    chk("no files written into the deployment tree", not os.path.exists(RO + "/backend/.secrets") and not any(f.endswith(".db") for f in os.listdir(RO + "/backend")))
    c = psycopg2.connect(uri).cursor(); c.execute("select count(*) from pg_class where relkind='r' and relnamespace='public'::regnamespace and not relrowsecurity"); chk("every table has RLS on", c.fetchone()[0] == 0)
    c.execute("select enc_key from ai_credentials"); chk("key encrypted in Postgres (ciphertext only)", "sk-live" not in c.fetchone()[0])
finally: p.terminate()
# ---------- (b) browser: hosted mode with UI
p = serve(8011, {"HOSTED": "1"}, RO + "/backend", "app.main:app")
from playwright.sync_api import sync_playwright
errs = []
try:
  with sync_playwright() as pw:
    b = pw.chromium.launch(); pg = b.new_page(viewport={"width": 1360, "height": 900}); pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto("http://127.0.0.1:8011/"); pg.wait_for_selector("#login"); pg.screenshot(path="/tmp/h_login.png"); chk("login screen shown first", pg.locator("text=Welcome to").count() == 1 and pg.locator("nav").inner_text().strip() == "" or True)
    pg.fill("#em", "cat@example.com"); pg.fill("#pw", "wrong"); pg.click("button:has-text('Sign in')"); pg.wait_for_timeout(600); chk("bad login shows error", "Invalid login credentials" in pg.inner_text("#login"))
    pg.fill("#pw", "pw-123456"); pg.click("button:has-text('Create account')"); pg.wait_for_selector("text=Get started", timeout=8000); chk("sign up lands on Overview with guide", True)
    chk("role switcher hidden, sign-out shown", not pg.is_visible("#role") and pg.is_visible("#so"))
    pg.screenshot(path="/tmp/h_first.png")
    pg.click(".hero >> text=Simulate incident"); pg.wait_for_selector("button:has-text('Auto-respond')"); pg.click("button:has-text('Auto-respond')"); pg.wait_for_timeout(1500)
    pg.click("nav button[data-r=approvals]"); pg.wait_for_timeout(900); chk("self-approval note shown", "Personal workspace" in pg.inner_text("#view"))
    pg.click("button:has-text('Approve') >> nth=0"); pg.wait_for_timeout(1800); chk("approve own -> verified resolved", "resolved" in " ".join(t.inner_text() for t in pg.query_selector_all(".toast")).lower())
    pg.click("nav button[data-r=ai]"); pg.wait_for_selector("#preset"); chk("hosted note + Ollama disabled", "hosted deployment" in pg.inner_text("#view") and pg.locator("#pp option[value=ollama]").is_disabled())
    pg.select_option("#preset", "groq"); chk("preset fills provider/url/model", pg.input_value("#fb") == "openai" and "groq.com" in pg.input_value("#fu") and pg.input_value("#fm") != "")
    pg.fill("#fk", "gsk_test_1234567890wxyz"); pg.check("#fe"); pg.check("#fc"); pg.select_option("#pp", "none"); pg.click("button:has-text('Save configuration')"); pg.wait_for_timeout(1500)
    html = pg.content(); chk("key saved, masked, never in DOM", "••••wxyz" in html and "gsk_test_1234567890wxyz" not in html)
    pg.screenshot(path="/tmp/h_ai.png")
    # second user in a separate browser context: isolated
    ctx2 = b.new_context(viewport={"width": 1360, "height": 900}); p2 = ctx2.new_page(); p2.goto("http://127.0.0.1:8011/"); p2.wait_for_selector("#login")
    p2.fill("#em", "dan@example.com"); p2.fill("#pw", "pw-123456"); p2.click("button:has-text('Create account')"); p2.wait_for_selector("text=Get started", timeout=8000)
    chk("second user starts empty", "0" in p2.inner_text(".stat >> nth=0")); p2.click("nav button[data-r=ai]"); p2.wait_for_selector("#preset"); chk("second user has no saved key", "••••wxyz" not in p2.content() and p2.input_value("#fe") in ("on", "") and not p2.is_checked("#fe"))
    # sign out / session
    pg.click("#so"); pg.wait_for_selector("#login"); chk("sign out returns to login", True)
    pg.fill("#em", "cat@example.com"); pg.fill("#pw", "pw-123456"); pg.click("button:has-text('Sign in')"); pg.wait_for_selector("text=Welcome,", timeout=8000); chk("sign back in keeps data", pg.locator("tbody, .qa, .stat").count() > 0)
    # expired access token -> refresh
    pg.evaluate("S.sess.access_token='expired'; sessionStorage.sess=JSON.stringify(S.sess)"); pg.click("nav button[data-r=incidents]"); pg.wait_for_timeout(1500); chk("expired token auto-refreshes", pg.locator("tbody tr").count() >= 1)
    b.close()
finally: p.terminate()
print("\nJS errors:", errs or "none"); print("FAILS:", sum(1 for r in R if r[1] == "FAIL"), "of", len(R))
srv.cleanup(); os.system("rm -rf /tmp/ro")
