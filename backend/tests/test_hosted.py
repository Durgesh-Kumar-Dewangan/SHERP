"""Hosted / multi-user behaviour: Supabase sign-in (mocked), workspace isolation, SSRF guard, per-user keys."""
import socket, pytest
from fastapi.testclient import TestClient
from app import main, providers as prov
from app.db import SessionLocal
from .conftest import H

USERS = {"tok-a": dict(name="alice", owner="uid-a", role="admin", email="a@x.com"), "tok-b": dict(name="bob", owner="uid-b", role="admin", email="b@x.com")}
HB = lambda t: {"Authorization": f"Bearer {t}"}
KEY = "sk-user-a-secret-0000aaaa"

@pytest.fixture
def sb(c, monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co"); monkeypatch.setenv("SUPABASE_ANON_KEY", "anon-public")
    monkeypatch.setattr(main, "sb_user", lambda t: USERS.get(t)); return c

def drill(c, tok, pattern="db_pool"): return c.post("/api/v1/simulator/drill", json=dict(pattern=pattern), headers=HB(tok)).json()

def test_config_is_public_and_leaks_no_secrets(c, sb):
    j = c.get("/api/v1/config").json(); assert j["auth_mode"] == "supabase" and j["supabase_anon_key"] == "anon-public" and j["self_approval"] is True
    assert set(j) == {"auth_mode", "supabase_url", "supabase_anon_key", "hosted", "self_approval"}

def test_token_mode_config_has_no_supabase_fields(c):
    j = c.get("/api/v1/config").json(); assert j["auth_mode"] == "tokens" and j["supabase_url"] is None and j["self_approval"] is False

def test_supabase_mode_rejects_missing_bad_and_dev_tokens(sb):
    assert sb.get("/api/v1/incidents").status_code == 401
    assert sb.get("/api/v1/incidents", headers=HB("garbage")).status_code == 401
    assert sb.get("/api/v1/incidents", headers=H("admin")).status_code == 401       # dev tokens are off in supabase mode
    assert sb.get("/api/v1/me", headers=HB("tok-a")).json() == dict(name="alice", role="admin", email="a@x.com")

def test_workspaces_are_isolated(sb):
    i = drill(sb, "tok-a"); sb.post(f"/api/v1/incidents/{i['id']}/auto-respond", headers=HB("tok-a"))
    assert len(sb.get("/api/v1/incidents", headers=HB("tok-a")).json()) == 1 and sb.get("/api/v1/incidents", headers=HB("tok-b")).json() == []
    for path in ("", "/audit", "/remediation", "/logs", "/analysis", "/recovery", "/evidence", "/report"): assert sb.get(f"/api/v1/incidents/{i['id']}{path}", headers=HB("tok-b")).status_code == 404, path
    rid = sb.get(f"/api/v1/incidents/{i['id']}/remediation", headers=HB("tok-a")).json()[0]["id"]
    assert sb.post(f"/api/v1/remediation/{rid}/execute", headers=HB("tok-b")).status_code == 404 and sb.post(f"/api/v1/remediation/{rid}/rollback", headers=HB("tok-b")).status_code == 404
    aid = sb.get("/api/v1/approvals/pending", headers=HB("tok-a")).json()[0]["id"]
    assert sb.get("/api/v1/approvals/pending", headers=HB("tok-b")).json() == [] and sb.post(f"/api/v1/approvals/{aid}/decision", json=dict(decision="approve"), headers=HB("tok-b")).status_code == 404
    assert sb.get("/api/v1/stats", headers=HB("tok-b")).json()["total"] == 0 and sb.get("/api/v1/audit", headers=HB("tok-b")).json() == []
    assert sb.post(f"/api/v1/incidents/{i['id']}/verify", headers=HB("tok-b")).status_code == 404
    assert sb.patch(f"/api/v1/incidents/{i['id']}", json=dict(severity=4), headers=HB("tok-b")).status_code == 404

def test_simulator_state_is_per_workspace_and_persisted(sb):
    drill(sb, "tok-a")
    assert sb.get("/api/v1/simulator/state", headers=HB("tok-a")).json()["purchase-order"]["healthy"] is False or any(not v["healthy"] for v in sb.get("/api/v1/simulator/state", headers=HB("tok-a")).json().values())
    assert all(v["healthy"] for v in sb.get("/api/v1/simulator/state", headers=HB("tok-b")).json().values())
    with SessionLocal() as db: assert any(not v["healthy"] for v in main.load_sim(db, "uid-a").svc.values())    # read back from the DB, not process memory
    sb.post("/api/v1/simulator/reset", headers=HB("tok-a")); assert all(v["healthy"] for v in sb.get("/api/v1/simulator/state", headers=HB("tok-a")).json().values())

def test_personal_workspace_can_approve_own_action_but_team_mode_cannot(sb, monkeypatch):
    i = drill(sb, "tok-a"); r = sb.post(f"/api/v1/incidents/{i['id']}/auto-respond", headers=HB("tok-a")).json(); assert r["awaiting_approval"] == 1
    aid = sb.get("/api/v1/approvals/pending", headers=HB("tok-a")).json()[0]["id"]
    monkeypatch.setenv("SELF_APPROVAL", "false"); assert sb.post(f"/api/v1/approvals/{aid}/decision", json=dict(decision="approve"), headers=HB("tok-a")).status_code == 403
    monkeypatch.setenv("SELF_APPROVAL", "true"); assert sb.post(f"/api/v1/approvals/{aid}/decision", json=dict(decision="approve"), headers=HB("tok-a")).status_code == 200
    assert sb.post(f"/api/v1/incidents/{i['id']}/verify", headers=HB("tok-a")).json()["result"] == "resolved"

def test_each_user_has_their_own_ai_keys(sb, monkeypatch):
    monkeypatch.setenv("ENCRYPTION_KEY", __import__("cryptography.fernet", fromlist=["Fernet"]).Fernet.generate_key().decode())
    r = sb.post("/api/v1/ai/settings", json=dict(primary="none", fallback="openai", fb_model="m", api_key=KEY, fallback_enabled=True, consent_costs=True, fb_base_url=""), headers=HB("tok-a")); assert r.status_code == 200 and KEY not in r.text
    sb_b = sb.get("/api/v1/ai/settings", headers=HB("tok-b")).json(); assert sb_b["credentials"] == [] and sb_b["fallback_enabled"] is False
    cid = r.json()["credentials"][0]["id"]; assert sb.delete(f"/api/v1/ai/credentials/{cid}", headers=HB("tok-b")).status_code == 404
    used = []; monkeypatch.setattr(prov.OpenAICompat, "generate", lambda self, p: used.append(self.key) or "x [L1]")
    with SessionLocal() as db:                                    # force B into the dangerous state: fallback enabled but B has no key of their own
        cb = main.get_cfg(db, "uid-b"); cb.fallback, cb.fallback_enabled = "openai", True; db.commit()
        assert main.get_cred(db, "uid-b", "openai") is None and main.get_cred(db, "uid-a", "openai") is not None
    ib = drill(sb, "tok-b"); sb.post(f"/api/v1/incidents/{ib['id']}/root-cause", headers=HB("tok-b")); assert used == []          # B's analysis never touches A's key
    ia = drill(sb, "tok-a"); sb.post(f"/api/v1/incidents/{ia['id']}/root-cause", headers=HB("tok-a")); assert used == [KEY]         # A's own key is used for A

def test_hosted_defaults_to_no_local_model_and_skips_ollama(sb):
    assert sb.get("/api/v1/ai/settings", headers=HB("tok-a")).json()["primary"] == "none"
    i = drill(sb, "tok-a"); r = sb.post(f"/api/v1/incidents/{i['id']}/root-cause", headers=HB("tok-a")).json()
    assert r["provider"] == "deterministic" and r["provider_failures"] == []        # no wasted attempt to reach a localhost Ollama

@pytest.mark.parametrize("url,msg", [("https://169.254.169.254/latest", "public address"), ("https://127.0.0.1", "public address"), ("https://10.1.2.3/v1", "public address"), ("http://api.groq.com/openai/v1", "https")])
def test_ssrf_guard_blocks_internal_and_plain_http_urls(sb, url, msg):
    r = sb.post("/api/v1/ai/settings", json=dict(primary="none", fallback="openai", fb_base_url=url, fb_model="m"), headers=HB("tok-a")); assert r.status_code == 422 and msg in r.text

def test_ssrf_guard_allows_public_https_and_explains_ollama_in_hosted_mode(sb, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, **k: [(2, 1, 6, "", ("93.184.216.34", 443))])
    assert sb.post("/api/v1/ai/settings", json=dict(primary="none", fallback="openai", fb_base_url="https://api.groq.com/openai/v1", fb_model="m"), headers=HB("tok-a")).status_code == 200
    monkeypatch.undo(); monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co"); monkeypatch.setenv("SUPABASE_ANON_KEY", "anon-public"); monkeypatch.setattr(main, "sb_user", lambda t: USERS.get(t))
    r = sb.post("/api/v1/ai/settings", json=dict(primary="ollama"), headers=HB("tok-a")); assert r.status_code == 422 and "your own machine" in r.text

def test_ssrf_is_rechecked_at_call_time(monkeypatch):
    monkeypatch.setenv("HOSTED", "1")
    with pytest.raises(prov.ProviderError): prov.OpenAICompat("https://127.0.0.1/v1", "k", "m").generate("hi")
    with pytest.raises(prov.ProviderError): prov.Ollama("http://localhost:11434", "m").test()

def test_hosted_without_encryption_key_refuses_to_store_keys_with_a_clear_error(sb, monkeypatch):
    monkeypatch.delenv("ENCRYPTION_KEY", raising=False)
    r = sb.post("/api/v1/ai/settings", json=dict(primary="none", fallback="openai", fb_model="m", api_key=KEY), headers=HB("tok-a")); assert r.status_code == 503 and "ENCRYPTION_KEY" in r.text and KEY not in r.text
