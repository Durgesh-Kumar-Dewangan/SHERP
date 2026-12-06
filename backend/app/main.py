"""FastAPI app: /api/v1. Roles: viewer < operator < approver < admin (tokens from API_TOKENS env)."""
import os, io, csv, json, time, logging, re, random
from pathlib import Path
from typing import Literal, Optional
from fastapi import FastAPI, Depends, Header, HTTPException, Response, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select, func, desc, text, update
from sqlalchemy.exc import IntegrityError
import httpx
from sqlalchemy.orm import Session
from . import core, providers as prov
from .db import *

logging.basicConfig(level=logging.INFO, format='{"t":"%(asctime)s","lvl":"%(levelname)s","msg":"%(message)s"}')
log = logging.getLogger("selfheal")
MAX_ATTEMPTS = 3
RANK = {"viewer": 0, "operator": 1, "approver": 2, "admin": 3}
def auth_mode(): return "supabase" if os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_ANON_KEY") else "tokens"
def self_approval(): return os.getenv("SELF_APPROVAL", "true" if auth_mode() == "supabase" else "false").lower() == "true"

_TOK = None
def tokens():
    global _TOK
    if _TOK is None:
        raw = os.getenv("API_TOKENS")
        if not raw:
            if os.getenv("APP_ENV") == "production": raise RuntimeError("API_TOKENS must be set in production")
            raw = "dev-viewer:bob:viewer,dev-operator:olivia:operator,dev-approver:alice:approver,dev-admin:root:admin"
        _TOK = {t: dict(name=n, role=r, owner="*") for t, n, r in (x.split(":") for x in raw.split(","))}
    return _TOK

_SB = {}
def sb_user(tok):
    """Verify a Supabase access token with the Supabase Auth server (works for any signing algorithm). Cached 60s."""
    hit = _SB.get(tok)
    if hit and hit[0] > time.time(): return hit[1]
    try: r = httpx.get(os.environ["SUPABASE_URL"].rstrip("/") + "/auth/v1/user", headers={"Authorization": "Bearer " + tok, "apikey": os.environ["SUPABASE_ANON_KEY"]}, timeout=5)
    except httpx.HTTPError: raise HTTPException(503, "Sign-in service unreachable")
    if r.status_code != 200: return None
    j = r.json(); role = (j.get("app_metadata") or {}).get("role"); email = j.get("email") or ""
    u = dict(name=(email.split("@")[0] or j["id"][:8]), owner=j["id"], role=role if role in RANK else os.getenv("DEFAULT_ROLE", "admin"), email=email)
    _SB[tok] = (time.time() + 60, u); return u

def auth(min_role="viewer"):
    def dep(authorization: Optional[str] = Header(None)):
        tok = (authorization or "").removeprefix("Bearer ").strip()
        u = (sb_user(tok) if tok else None) if auth_mode() == "supabase" else tokens().get(tok)
        if not u: raise HTTPException(401, "Missing or invalid token")
        if RANK[u["role"]] < RANK[min_role]: raise HTTPException(403, f"Requires role '{min_role}' or higher")
        return u
    return dep

app = FastAPI(title="SHERP: Self-Healing ERP Incident Response", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173").split(","), allow_methods=["*"], allow_headers=["*"])

@app.middleware("http")
async def timing(request: Request, call_next):
    if not READY[0]:    # serverless adapters may not fire startup events: initialise lazily, once per process
        try: init()
        except Exception as e:
            log.error(f"init failed: {type(e).__name__}"); return JSONResponse({"detail": "Database unavailable"}, status_code=503)
    t = time.perf_counter(); r = await call_next(request)
    log.info(f"{request.method} {request.url.path} {r.status_code} {(time.perf_counter()-t)*1000:.1f}ms"); return r

def seed(db: Session):
    if db.scalar(select(func.count(Runbook.id))): return
    for slug, title, kind, body, tags in core.RUNBOOKS: db.add(Runbook(slug=slug, title=title, kind=kind, body=body, tags=tags))
    db.commit()

READY = [False]
def init():
    if engine.dialect.name == "sqlite" and os.getenv("AUTO_MIGRATE", "1") != "0":
        Base.metadata.create_all(engine)
    with SessionLocal() as db: seed(db)
    READY[0] = True

@app.on_event("startup")
def startup(): init()

def row(o): return {c.name: getattr(o, c.name) for c in o.__table__.columns}
def audit(db, incident_id, actor, event, detail=None, owner=None):
    if owner is None:
        inc = db.get(Incident, incident_id) if incident_id else None; owner = inc.owner if inc else "*"
    db.add(AuditEvent(incident_id=incident_id, actor=actor, event=event, detail=detail or {}, owner=owner)); db.flush()
def get_inc(db, id, u=None):
    i = db.get(Incident, id)
    if not i or (u and u["owner"] != "*" and i.owner != u["owner"]): raise HTTPException(404, "Incident not found")   # other users' data looks nonexistent
    return i
def own_ids(db, u):
    q = select(Incident.id)
    if u["owner"] != "*": q = q.where(Incident.owner == u["owner"])
    return list(db.scalars(q))
def load_sim(db, owner):
    r = db.get(SimState, owner); s = core.Simulator()
    if r: s.svc, s.transient_failures = r.state["svc"], r.state["transient"]
    return s
def save_sim(db, owner, s):
    st = dict(svc=s.svc, transient=s.transient_failures); r = db.get(SimState, owner)
    if r: r.state = st
    else: db.add(SimState(owner=owner, state=st))
    db.flush()
def logs_of(db, id):
    return [row(l) for l in db.scalars(select(LogRecord).where(LogRecord.incident_id == id).order_by(LogRecord.id))]
def latest(db, id, kind):
    return db.scalar(select(Analysis).where(Analysis.incident_id == id, Analysis.kind == kind).order_by(desc(Analysis.id)))
def kb_docs(db, u=None):
    o = u["owner"] if u else "*"; cur = {}
    rows = db.scalars(select(Runbook).where(Runbook.owner.in_(["*", o]))).all()
    for r in sorted(rows, key=lambda r: (r.slug, r.owner != "*", r.version)): cur[r.slug] = r      # a user's own version overrides the shared one
    return [dict(row(r)) for r in cur.values()]
def verified_cases(db, inc, patterns):
    if not patterns: return []
    q = select(Incident).where(Incident.id != inc.id, Incident.owner == inc.owner,
                               Incident.service == inc.service, Incident.status == "resolved").order_by(desc(Incident.resolved_at)).limit(200)
    cases = []
    for previous in db.scalars(q):
        verification = db.scalar(select(Verification).where(Verification.incident_id == previous.id).order_by(desc(Verification.id)))
        if not verification or verification.result != "resolved" or not verification.remediation_id: continue
        rem = db.get(Remediation, verification.remediation_id)
        if not rem or rem.status != "executed" or not rem.before or not verification.after: continue
        if rem.before.get("healthy") or rem.before.get("error_rate", 0) < 0.02: continue
        matching = {l["pattern"] for l in logs_of(db, previous.id)} & patterns & set(core.ACTIONS.get(rem.action, {}).get("fixes", []))
        if not matching: continue
        cases.append(dict(incident_id=previous.id, patterns=sorted(matching), action=rem.action,
                          verification_id=verification.id, summary=verification.summary))
        if len(cases) == 5: break
    return cases

def get_cfg(db, owner="*"):
    c = db.scalar(select(ProviderConfig).where(ProviderConfig.owner == owner))
    if not c: c = ProviderConfig(owner=owner, primary="none" if prov.hosted() else "ollama"); db.add(c); db.commit()
    return c
def get_cred(db, owner, provider): return db.scalar(select(Credential).where(Credential.owner == owner, Credential.provider == provider))

# ---------- schemas ----------
class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=200); description: str = ""; service: str
    logs: str = ""; events: list[dict] = []; source: Literal["manual", "alert", "import"] = "manual"
class IncidentPatch(BaseModel):
    status: Optional[Literal["received", "investigating", "awaiting_approval", "resolved", "escalated"]] = None
    severity: Optional[int] = Field(None, ge=1, le=4); title: Optional[str] = None
class LogsIn(BaseModel): text: str = ""; events: list[dict] = []
class DecisionIn(BaseModel): decision: Literal["approve", "reject"]; note: str = ""
class DocIn(BaseModel):
    slug: str = Field(min_length=2, max_length=60); title: str; body: str
    kind: Literal["runbook", "document", "incident_record"] = "document"; tags: list[str] = []
class SettingsIn(BaseModel):
    primary: Literal["ollama", "none"] = "ollama"
    ollama_url: str = "http://localhost:11434"; ollama_model: str = "llama3.1:8b"
    fallback: Literal["none", "openai", "anthropic", "gemini"] = "none"; fallback_enabled: bool = False
    fb_base_url: str = ""; fb_model: str = ""; api_key: Optional[str] = None; consent_costs: bool = False
class TestIn(BaseModel): provider: Literal["ollama", "openai", "anthropic", "gemini"] = "ollama"
class InjectIn(BaseModel): service: str; pattern: str

def ingest(db, inc, text, events):
    text = text + "\n" + "\n".join(json.dumps(e) for e in events)
    n = 0
    for l in core.parse_logs(text):
        db.add(LogRecord(incident_id=inc.id, ts=l["ts"], level=l["level"], service=l["service"], message=l["message"], fields=l["fields"],
                         pattern=core.match_pattern(l["message"]) if l["level"] in core.SIGNAL else None)); n += 1
    db.flush(); return n

# ---------- health ----------
@app.get("/api/v1/health")
def health(db: Session = Depends(get_db)):
    db.execute(select(1)); return dict(status="ok", db="up", version=app.version)

# ---------- incidents ----------
@app.post("/api/v1/incidents", status_code=201)
def create_incident(b: IncidentIn, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    if b.service not in core.SERVICES: raise HTTPException(422, f"Unknown service. Registered: {', '.join(core.SERVICES)}")
    n = db.scalar(select(func.count(Incident.id))) or 0
    for k in range(6):
        inc = Incident(id=f"INC-{1001+n+k}", title=b.title, description=b.description, service=b.service, source=b.source, severity=4, severity_reason="", owner=u["owner"])
        try: db.add(inc); db.flush(); break
        except IntegrityError: db.rollback()
    else: raise HTTPException(503, "Could not allocate an incident id, please retry")
    count = ingest(db, inc, b.logs, b.events)
    inc.severity, inc.severity_reason = core.severity(inc.service, logs_of(db, inc.id))
    audit(db, inc.id, u["name"], "Incident received", dict(severity=inc.severity, rule=inc.severity_reason, source=b.source))
    if count: audit(db, inc.id, u["name"], "Logs collected", dict(records=count))
    db.commit(); return row(inc)

@app.get("/api/v1/incidents")
def list_incidents(status: Optional[str] = None, severity: Optional[int] = None, q: str = "", db: Session = Depends(get_db), u=Depends(auth())):
    s = select(Incident).order_by(desc(Incident.created_at), desc(Incident.id))
    if u["owner"] != "*": s = s.where(Incident.owner == u["owner"])
    if status: s = s.where(Incident.status == status)
    if severity: s = s.where(Incident.severity == severity)
    r = [row(i) for i in db.scalars(s)]
    return [i for i in r if q.lower() in (i["title"] + i["service"] + i["id"]).lower()]

@app.get("/api/v1/incidents/{id}")
def get_incident(id: str, db: Session = Depends(get_db), u=Depends(auth())): return row(get_inc(db, id, u))

@app.patch("/api/v1/incidents/{id}")
def patch_incident(id: str, b: IncidentPatch, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id, u); ch = b.model_dump(exclude_none=True)
    if ch.get("status") == "resolved": raise HTTPException(409, "Incidents become resolved only through verification (POST /verify)")
    for k, v in ch.items(): setattr(inc, k, v)
    audit(db, id, u["name"], "Incident updated", ch); db.commit(); return row(inc)

@app.post("/api/v1/incidents/{id}/logs")
def add_logs(id: str, b: LogsIn, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id, u); n = ingest(db, inc, b.text, b.events)
    old = inc.severity; inc.severity, inc.severity_reason = core.severity(inc.service, logs_of(db, id))
    audit(db, id, u["name"], "Logs collected", dict(records=n))
    if old != inc.severity: audit(db, id, "system", "Severity re-evaluated", dict(old=old, new=inc.severity, rule=inc.severity_reason))
    db.commit(); return dict(ingested=n, severity=inc.severity, severity_reason=inc.severity_reason)

@app.get("/api/v1/incidents/{id}/logs")
def get_logs(id: str, db: Session = Depends(get_db), u=Depends(auth())): get_inc(db, id, u); return logs_of(db, id)

# ---------- evidence + investigation ----------
@app.post("/api/v1/incidents/{id}/analyse")
def analyse(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id, u); logs = logs_of(db, id)
    for e in db.scalars(select(Evidence).where(Evidence.incident_id == id)): db.delete(e)
    docs = kb_docs(db, u)
    dependencies = core.dependency_health(load_sim(db, inc.owner), inc.service)
    for dependency in dependencies:
        health = dependency["health"]
        db.add(Evidence(incident_id=id, kind="dependency", ref=dependency["service"], summary=f"{dependency['service']}: {'healthy' if health['healthy'] else 'degraded'}", data=health))
    for pid, g in core.group_patterns(logs).items():
        db.add(Evidence(incident_id=id, kind="log_group", ref=pid, summary=f"{len(g['ids'])} record(s): {core.PAT[pid]['cause']}", data=dict(log_ids=g["ids"], first=g["first"], last=g["last"], services=sorted(g["services"]))))
        matching = next((d for d in docs if d["slug"] == core.PAT[pid]["runbook"] and d["kind"] == "runbook"), None)
        if matching:
            db.add(Evidence(incident_id=id, kind="knowledge", ref=matching["slug"], summary=matching["title"], data=dict(slug=matching["slug"], version=matching["version"], kind=matching["kind"], body=matching["body"])))
    audit(db, id, u["name"], "Evidence retrieved", dict(log_records=len(logs), dependencies=dependencies)); db.commit()
    return [row(e) for e in db.scalars(select(Evidence).where(Evidence.incident_id == id))]

@app.get("/api/v1/incidents/{id}/evidence")
def evidence(id: str, db: Session = Depends(get_db), u=Depends(auth())):
    get_inc(db, id, u); return [row(e) for e in db.scalars(select(Evidence).where(Evidence.incident_id == id))]

@app.post("/api/v1/incidents/{id}/classify")
def classify(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id, u); c = core.classify(inc.description, logs_of(db, id), inc.service)
    inc.category = c.category
    if inc.status == "received": inc.status = "investigating"
    db.add(Analysis(incident_id=id, kind="classification", data=c.model_dump(), provider="deterministic"))
    audit(db, id, u["name"], "Classification completed", dict(category=c.category)); db.commit(); return c.model_dump()

def grounded(text, valid_ids):
    """Reject LLM text that cites no evidence or cites records that do not exist."""
    cited = {int(x) for x in re.findall(r"\[L(\d+)\]", text or "")}
    return bool(cited) and cited <= set(valid_ids)

@app.post("/api/v1/incidents/{id}/root-cause")
def root_cause(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id, u); logs = logs_of(db, id)
    r = core.rca(logs, {d["slug"] for d in kb_docs(db, u)}); out = r.model_dump(); out["summary"] = core.summary(r); provider = "deterministic"; failures = []
    if r.causes and not r.insufficient_evidence:
        ev = [l for l in logs if l["id"] in r.causes[0].evidence_ids][:6]
        prompt = ("Using ONLY the evidence below, write a 3-sentence diagnosis. Cite log records like [L12]. Do not mention anything not in the evidence.\n"
                  f"Cause: {r.causes[0].cause}\n" + "\n".join(f"[L{l['id']}] {l['service']} {l['message']}" for l in ev))
        cfg = get_cfg(db, inc.owner); res = prov.generate(cfg, get_cred(db, inc.owner, cfg.fallback), prompt); failures = res["failures"]
        if res["text"] and grounded(res["text"], [l["id"] for l in logs]): out["narrative"] = res["text"]; provider = res["provider"]
        elif res["text"]: failures.append(dict(provider=res["provider"], error="Discarded: output was not grounded in stored evidence"))
    out.setdefault("narrative", out["summary"]); out["provider"] = provider; out["provider_failures"] = failures
    out["verified_cases"] = verified_cases(db, inc, {c.pattern for c in r.causes})
    db.add(Analysis(incident_id=id, kind="rca", data=out, provider=provider))
    audit(db, id, u["name"], "Root cause analysis completed", dict(provider=provider, insufficient=r.insufficient_evidence, top=(r.causes[0].cause if r.causes else None), provider_failures=failures))
    db.commit(); return out

@app.get("/api/v1/incidents/{id}/analysis")
def analysis(id: str, db: Session = Depends(get_db), u=Depends(auth())):
    get_inc(db, id, u); c, r = latest(db, id, "classification"), latest(db, id, "rca")
    return dict(classification=c.data if c else None, root_cause=r.data if r else None)

# ---------- knowledge ----------
@app.post("/api/v1/knowledge/documents", status_code=201)
def add_doc(b: DocIn, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    v = (db.scalar(select(func.max(Runbook.version)).where(Runbook.slug == b.slug, Runbook.owner == u["owner"])) or 0) + 1
    d = Runbook(slug=b.slug, title=b.title, kind=b.kind, body=b.body, tags=b.tags, version=v, owner=u["owner"]); db.add(d)
    audit(db, None, u["name"], "Knowledge document saved", dict(slug=b.slug, version=v), u["owner"]); db.commit(); return row(d)
@app.get("/api/v1/knowledge/search")
def search(q: str, k: int = 5, db: Session = Depends(get_db), u=Depends(auth())): return core.kb_search(kb_docs(db, u), q, k)
@app.get("/api/v1/runbooks")
def runbooks(db: Session = Depends(get_db), u=Depends(auth())): return [d for d in kb_docs(db, u) if d["kind"] == "runbook"]
@app.get("/api/v1/services")
def services(db: Session = Depends(get_db), u=Depends(auth())):
    sim = load_sim(db, u["owner"]); return [dict(name=s, depends_on=d, health=sim.health(s)) for s, d in core.SERVICES.items()]

# ---------- remediation ----------
@app.post("/api/v1/incidents/{id}/remediation-plan")
def remediation_plan(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id, u); a = latest(db, id, "rca")
    if not a: raise HTTPException(409, "Run root-cause analysis before planning remediation")
    recs = core.plan(core.RCAResult(**{k: a.data[k] for k in ("causes", "insufficient_evidence", "methodology", "investigation_steps")}), inc.service, id)
    for r in recs:
        supporting = [c for c in a.data.get("verified_cases", []) if c["action"] == r["action"]]
        if supporting:
            r["reason"] += f"; {len(supporting)} similar simulator resolution(s) verified previously"
            r["verified_cases"] = supporting
        if core.classify_action(r["action"]) == "prohibited": continue
        if not db.scalar(select(Remediation).where(Remediation.idempotency_key == r["idempotency_key"])):
            db.add(Remediation(incident_id=id, action=r["action"], service=inc.service, risk_class=r["risk_class"], risk=r["risk"], plan=r, idempotency_key=r["idempotency_key"]))
    audit(db, id, u["name"], "Remediation plan created", dict(actions=[r["action"] for r in recs])); db.commit()
    return remediation_list(id, db, u)

def _rem_out(db, r):
    ap = db.scalar(select(Approval).where(Approval.remediation_id == r.id).order_by(desc(Approval.id)))
    return dict(row(r), approval=row(ap) if ap else None)
@app.get("/api/v1/incidents/{id}/remediation")
def remediation_list(id: str, db: Session = Depends(get_db), u=Depends(auth())):
    get_inc(db, id, u); return [_rem_out(db, r) for r in db.scalars(select(Remediation).where(Remediation.incident_id == id).order_by(Remediation.id))]

def run_rem(db, rem, actor):
    if rem.service not in core.SERVICES:
        rem.status, rem.result = "failed", dict(error="precondition: service not registered")
        inc = get_inc(db, rem.incident_id); inc.status, inc.resolved_at = "escalated", None
        audit(db, rem.incident_id, "system", "Incident escalated", dict(reason="Service is not registered; human investigation required")); return
    owner = get_inc(db, rem.incident_id).owner; sim = load_sim(db, owner); last = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try: before, after = sim.apply(rem.action, rem.service); break
        except core.TransientError as e:
            last = str(e); audit(db, rem.incident_id, "executor", "Remediation retry", dict(action=rem.action, attempt=attempt, error=last))
    else:
        rem.status, rem.result = "failed", dict(error=last, attempts=MAX_ATTEMPTS); save_sim(db, owner, sim)
        inc = get_inc(db, rem.incident_id); inc.status, inc.resolved_at = "escalated", None
        audit(db, rem.incident_id, "executor", "Remediation failed", dict(action=rem.action, error=last))
        audit(db, rem.incident_id, "system", "Incident escalated", dict(reason="Simulator execution failed after retries; human investigation required")); return
    save_sim(db, owner, sim)
    rem.before, rem.after, rem.status, rem.executed_at, rem.result = before, after, "executed", now(), dict(attempts=attempt, executed_by=actor)
    if rem.action == "escalate": get_inc(db, rem.incident_id).status = "escalated"
    audit(db, rem.incident_id, "executor", "Remediation executed", dict(action=rem.action, attempts=attempt, before=before, after=after))

@app.post("/api/v1/remediation/{id}/execute")
def execute(id: int, response: Response, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    rem = db.get(Remediation, id)
    if not rem: raise HTTPException(404, "Remediation not found")
    get_inc(db, rem.incident_id, u); cls = core.classify_action(rem.action)
    if cls == "prohibited": raise HTTPException(403, "Prohibited or unsupported action")
    if rem.status == "executed": return dict(_rem_out(db, rem), idempotent=True)
    approval_required = core.requires_approval(rem.action)
    if approval_required and rem.status == "awaiting_approval":
        response.status_code = 202; return dict(_rem_out(db, rem), message="Waiting for human approval")
    if rem.status != "proposed": raise HTTPException(409, f"Cannot execute remediation in {rem.status} state")
    next_status = "awaiting_approval" if approval_required else "executing"
    claimed = db.execute(update(Remediation).where(Remediation.id == id, Remediation.status == "proposed").values(status=next_status))
    if claimed.rowcount != 1: raise HTTPException(409, "Remediation state changed; refresh and try again")
    if approval_required:
        ap = Approval(remediation_id=id, incident_id=rem.incident_id, requested_by=u["name"]); db.add(ap)
        get_inc(db, rem.incident_id).status = "awaiting_approval"
        audit(db, rem.incident_id, u["name"], "Approval requested", dict(action=rem.action, risk=rem.risk)); db.commit(); response.status_code = 202
        return dict(_rem_out(db, rem), message="Waiting for human approval")
    run_rem(db, rem, u["name"]); db.commit(); return _rem_out(db, rem)

@app.post("/api/v1/remediation/{id}/rollback")
def rollback(id: int, db: Session = Depends(get_db), u=Depends(auth("approver"))):
    rem = db.get(Remediation, id)
    if not rem: raise HTTPException(404, "Remediation not found")
    inc_ = get_inc(db, rem.incident_id, u)
    if rem.status != "executed" or not core.ACTIONS[rem.action]["rollback"]: raise HTTPException(409, "Only executed actions with rollback support can be rolled back")
    sim = load_sim(db, inc_.owner); sim.restore(rem.service, rem.before); save_sim(db, inc_.owner, sim); rem.status = "rolled_back"
    inc_.status, inc_.resolved_at = "investigating", None
    audit(db, rem.incident_id, u["name"], "Remediation rolled back", dict(action=rem.action, restored=rem.before)); db.commit(); return _rem_out(db, rem)

# ---------- approvals ----------
@app.get("/api/v1/approvals/pending")
def pending(db: Session = Depends(get_db), u=Depends(auth())):
    ids = own_ids(db, u)
    return [dict(row(a), remediation=row(db.get(Remediation, a.remediation_id))) for a in db.scalars(select(Approval).where(Approval.status == "pending", Approval.incident_id.in_(ids)))]
@app.get("/api/v1/approvals")
def approvals_all(db: Session = Depends(get_db), u=Depends(auth())):
    return [row(a) for a in db.scalars(select(Approval).where(Approval.incident_id.in_(own_ids(db, u))).order_by(desc(Approval.id)))]

@app.post("/api/v1/approvals/{id}/decision")
def decide(id: int, b: DecisionIn, db: Session = Depends(get_db), u=Depends(auth("approver"))):
    ap = db.get(Approval, id)
    if not ap: raise HTTPException(404, "Approval not found")
    get_inc(db, ap.incident_id, u)
    if ap.status != "pending": raise HTTPException(409, f"Already {ap.status}")
    if ap.requested_by == u["name"] and not self_approval(): raise HTTPException(403, "Separation of duties: you cannot decide your own request")
    rem = db.get(Remediation, ap.remediation_id)
    if not rem or rem.incident_id != ap.incident_id or not core.requires_approval(rem.action):
        raise HTTPException(409, "Approval does not match a corrective remediation")
    status = "approved" if b.decision == "approve" else "rejected"
    claimed = db.execute(update(Approval).where(Approval.id == id, Approval.status == "pending").values(
        status=status, decided_by=u["name"], decided_at=now(), note=b.note))
    if claimed.rowcount != 1: raise HTTPException(409, "Approval has already been decided")
    next_status = "executing" if b.decision == "approve" else "rejected"
    claimed = db.execute(update(Remediation).where(Remediation.id == rem.id, Remediation.status == "awaiting_approval").values(status=next_status))
    if claimed.rowcount != 1: raise HTTPException(409, "Remediation is no longer awaiting approval")
    audit(db, ap.incident_id, u["name"], f"Approval {status}", dict(action=rem.action, note=b.note))
    verification = None
    if b.decision == "approve":
        run_rem(db, rem, u["name"])
        db.flush()
        unfinished = db.scalar(select(func.count(Remediation.id)).where(
            Remediation.incident_id == ap.incident_id,
            Remediation.status.in_(["proposed", "awaiting_approval", "executing"])))
        if not unfinished: verification = verify(ap.incident_id, db, u)
    else:
        inc = get_inc(db, ap.incident_id); inc.status, inc.resolved_at = "escalated", None
        audit(db, ap.incident_id, "system", "Incident escalated", dict(reason="Remediation rejected; human investigation required"))
    db.commit(); return dict(approval=row(ap), remediation=row(rem), verification=verification)

# ---------- verification ----------
@app.post("/api/v1/incidents/{id}/verify")
def verify(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id, u)
    blocked = db.scalar(select(Remediation).where(Remediation.incident_id == id, Remediation.status.in_(["failed", "rejected"])).order_by(desc(Remediation.id)))
    unfinished = db.scalar(select(Remediation.id).where(Remediation.incident_id == id, Remediation.status.in_(["proposed", "awaiting_approval", "executing"])).limit(1))
    if unfinished and not blocked:
        raise HTTPException(409, "Remediation is still pending; complete the plan before verifying recovery")
    rem = db.scalar(select(Remediation).where(Remediation.incident_id == id, Remediation.status == "executed", Remediation.action != "request_diagnostics").order_by(desc(Remediation.id)))
    if blocked:
        inc.status, inc.resolved_at = "escalated", None
        v = Verification(incident_id=id, remediation_id=blocked.id, result="verification_failed", summary=f"Remediation was {blocked.status}; escalated for human investigation.")
    elif not rem:
        v = Verification(incident_id=id, result="awaiting_investigation", summary="No executed remediation to verify; further investigation is needed.")
    else:
        sim = load_sim(db, inc.owner)
        after = sim.health(inc.service)
        dependencies = core.dependency_health(sim, inc.service)
        unhealthy = [d["service"] for d in dependencies if not d["health"]["healthy"] or d["health"]["error_rate"] >= 0.02]
        res = "verification_failed" if rem.action == "escalate" else core.verify_result(rem.before, after)
        if res == "resolved" and unhealthy: res = "partially_resolved"
        dependency_summary = f"; unhealthy dependencies: {', '.join(unhealthy)}" if unhealthy else "; dependencies healthy"
        v = Verification(incident_id=id, remediation_id=rem.id, result=res, before=rem.before, after=after,
                         summary=f"{res.replace('_', ' ')}: error rate {rem.before['error_rate']:.1%} -> {after['error_rate']:.1%}, latency {rem.before['latency_ms']}ms -> {after['latency_ms']}ms{dependency_summary}")
        audit(db, id, u["name"], "Dependencies checked", dict(stage="verification", dependencies=dependencies))
        if res == "resolved": inc.status, inc.resolved_at = "resolved", now()
        elif res == "verification_failed": inc.status, inc.resolved_at = "escalated", None
        else: inc.status, inc.resolved_at = "investigating", None
    db.add(v); audit(db, id, u["name"], "Recovery verified", dict(result=v.result, summary=v.summary)); db.commit(); return row(v)
@app.get("/api/v1/incidents/{id}/recovery")
def recovery(id: str, db: Session = Depends(get_db), u=Depends(auth())):
    get_inc(db, id, u); return [row(v) for v in db.scalars(select(Verification).where(Verification.incident_id == id).order_by(desc(Verification.id)))]

# ---------- audit, stats, reports ----------
@app.get("/api/v1/incidents/{id}/audit")
def inc_audit(id: str, db: Session = Depends(get_db), u=Depends(auth())):
    get_inc(db, id, u); return [row(a) for a in db.scalars(select(AuditEvent).where(AuditEvent.incident_id == id).order_by(AuditEvent.id))]
@app.get("/api/v1/audit")
def all_audit(limit: int = 200, db: Session = Depends(get_db), u=Depends(auth())):
    q = select(AuditEvent).order_by(desc(AuditEvent.id)).limit(limit)
    if u["owner"] != "*": q = q.where(AuditEvent.owner == u["owner"])
    return [row(a) for a in db.scalars(q)]

@app.get("/api/v1/stats")
def stats(db: Session = Depends(get_db), u=Depends(auth())):
    ids = own_ids(db, u); inc = [db.get(Incident, i) for i in ids]
    ver = list(db.scalars(select(Verification).where(Verification.incident_id.in_(ids)))) if ids else []
    done = [(i.resolved_at - i.created_at).total_seconds() for i in inc if i.resolved_at]; vv = [v for v in ver if v.result != "awaiting_investigation"]
    pend = db.scalar(select(func.count(Approval.id)).where(Approval.status == "pending", Approval.incident_id.in_(ids))) if ids else 0
    return dict(total=len(inc), open=sum(i.status != "resolved" for i in inc), critical=sum(i.severity == 1 and i.status != "resolved" for i in inc),
                resolved=sum(i.status == "resolved" for i in inc), pending_approvals=pend,
                recovery_success_rate=(round(sum(v.result == "resolved" for v in vv) / len(vv), 3) if vv else None),
                avg_resolution_seconds=(round(sum(done) / len(done), 1) if done else None))

@app.get("/api/v1/incidents/{id}/report")
def report(id: str, format: Literal["json", "csv", "pdf"] = "json", db: Session = Depends(get_db), u=Depends(auth())):
    inc = get_inc(db, id, u); events = inc_audit(id, db, u)
    if format == "csv":
        s = io.StringIO(); w = csv.writer(s); w.writerow(["time", "actor", "event", "detail"])
        for e in events: w.writerow([e["ts"], e["actor"], e["event"], json.dumps(e["detail"])])
        return Response(s.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={id}.csv"})
    if format == "pdf":
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet
        st = getSampleStyleSheet(); buf = io.BytesIO(); doc = SimpleDocTemplate(buf, pagesize=A4)
        rca_ = latest(db, id, "rca"); rec = recovery(id, db, u)
        parts = [Paragraph(f"Incident report {inc.id}: {inc.title}", st["Title"]), Paragraph(f"Service: {inc.service} | SEV-{inc.severity} | Status: {inc.status}", st["Normal"]),
                 Paragraph(f"Severity rule: {inc.severity_reason}", st["Normal"]), Spacer(1, 12),
                 Paragraph("Diagnosis: " + (rca_.data["summary"] if rca_ else "not run"), st["Normal"]),
                 Paragraph("Recovery: " + (rec[0]["summary"] if rec else "not verified"), st["Normal"]), Spacer(1, 12), Paragraph("Audit trail", st["Heading2"])]
        parts += [Paragraph(f"{e['ts']:%Y-%m-%d %H:%M:%S} {e['actor']}: {e['event']}", st["Normal"]) for e in events]
        doc.build(parts); return Response(buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename={id}.pdf"})
    return dict(incident=row(inc), logs=logs_of(db, id), evidence=evidence(id, db, u), analysis=analysis(id, db, u), remediation=remediation_list(id, db, u),
                recovery=recovery(id, db, u), audit=events)

# ---------- simulator (state persisted per workspace in the database) ----------
@app.get("/api/v1/simulator/state")
def sim_state(db: Session = Depends(get_db), u=Depends(auth())): return load_sim(db, u["owner"]).svc
@app.post("/api/v1/simulator/inject")
def sim_inject(b: InjectIn, db: Session = Depends(get_db), u=Depends(auth("admin"))):
    if b.pattern not in core.PAT: raise HTTPException(422, "Unknown fault pattern")
    sim = load_sim(db, u["owner"])
    try: sim.inject(b.service, b.pattern)
    except KeyError: raise HTTPException(422, "Unknown service")
    save_sim(db, u["owner"], sim); db.commit(); return sim.svc[b.service]
@app.post("/api/v1/simulator/transient/{n}")
def sim_transient(n: int, db: Session = Depends(get_db), u=Depends(auth("admin"))):
    sim = load_sim(db, u["owner"]); sim.transient_failures = n; save_sim(db, u["owner"], sim); db.commit(); return dict(transient_failures=n)
@app.post("/api/v1/simulator/reset")
def sim_reset(db: Session = Depends(get_db), u=Depends(auth("admin"))): save_sim(db, u["owner"], core.Simulator()); db.commit(); return dict(ok=True)

# ---------- AI providers (per user workspace) ----------
def _settings_out(db, u):
    o = u["owner"]; c = get_cfg(db, o)
    creds = [dict(id=x.id, provider=x.provider, masked=x.masked, created_at=x.created_at) for x in db.scalars(select(Credential).where(Credential.owner == o))]
    return dict({k: v for k, v in row(c).items() if k != "owner"}, credentials=creds, hosted=prov.hosted(),
                fallback_status=("active" if c.fallback_enabled and any(x["provider"] == c.fallback for x in creds) else "off"),
                cost_warning="Providers bill your own account (some have free tiers). Nothing is sent to them unless you enable the fallback.")
@app.get("/api/v1/ai/providers")
def providers_list(u=Depends(auth())): return prov.SUPPORTED
@app.get("/api/v1/ai/settings")
def ai_settings(db: Session = Depends(get_db), u=Depends(auth("admin"))): return _settings_out(db, u)

@app.post("/api/v1/ai/settings")
def save_settings(b: SettingsIn, db: Session = Depends(get_db), u=Depends(auth("admin"))):
    o = u["owner"]; c = get_cfg(db, o)
    if b.api_key and b.fallback == "none": raise HTTPException(422, "Choose a fallback provider before saving a key")
    has_key = bool(b.api_key) or bool(get_cred(db, o, b.fallback))
    if b.fallback_enabled and (b.fallback == "none" or not has_key): raise HTTPException(422, "Fallback needs a provider and a saved key")
    if b.fallback_enabled and not b.consent_costs: raise HTTPException(422, "Confirm that you understand third-party provider costs (consent_costs=true)")
    for label, val in (("Ollama URL", b.ollama_url if b.primary == "ollama" else ""), ("API base URL", b.fb_base_url)):
        if val:
            try: prov.assert_public(val, label)
            except prov.ProviderError as e:
                hint = " Local Ollama only works when SHERP runs on your own machine; choose 'No local model' or use a public https URL." if label == "Ollama URL" and prov.hosted() else ""
                raise HTTPException(422, str(e) + "." + hint)
    if b.api_key:
        try: enc = prov.encrypt(b.api_key)
        except prov.ProviderError as e: raise HTTPException(503, str(e))
        old = get_cred(db, o, b.fallback)
        if old: db.delete(old)
        db.flush(); db.add(Credential(owner=o, provider=b.fallback, enc_key=enc, masked=prov.mask(b.api_key)))
    for k in ("primary", "ollama_url", "ollama_model", "fallback", "fallback_enabled", "fb_base_url", "fb_model"): setattr(c, k, getattr(b, k))
    audit(db, None, u["name"], "AI provider settings saved", dict(fallback=b.fallback, enabled=b.fallback_enabled, key_updated=bool(b.api_key)), o); db.commit()
    return _settings_out(db, u)

@app.post("/api/v1/ai/providers/test")
def test_provider(b: TestIn, db: Session = Depends(get_db), u=Depends(auth("admin"))):
    o = u["owner"]; c = get_cfg(db, o); secret = ""
    try:
        if b.provider == "ollama": detail = prov.Ollama(c.ollama_url, c.ollama_model).test()
        else:
            cred = get_cred(db, o, b.provider)
            if not cred: raise prov.ProviderError("No key saved for this provider")
            secret = prov.decrypt(cred.enc_key); detail = prov.ADAPTERS[b.provider](c.fb_base_url, secret, c.fb_model).test()
        ok = True
    except prov.ProviderError as e: ok, detail = False, str(e).replace(secret, "[redacted]") if secret else str(e)
    c.last_tested, c.status = now(), ("Connected" if ok else f"Failed: {detail}")[:200]; db.commit()
    return dict(ok=ok, detail=detail, tested_at=c.last_tested)

@app.delete("/api/v1/ai/credentials/{id}", status_code=204)
def delete_cred(id: int, db: Session = Depends(get_db), u=Depends(auth("admin"))):
    x = db.get(Credential, id)
    if not x or (u["owner"] != "*" and x.owner != u["owner"]): raise HTTPException(404, "Credential not found")
    c = get_cfg(db, x.owner)
    if c.fallback == x.provider: c.fallback_enabled = False
    db.delete(x); audit(db, None, u["name"], "AI credential deleted", dict(provider=x.provider), x.owner); db.commit()

# ---------- controllability: identity, drills, one-click orchestration ----------
@app.get("/api/v1/me")
def me(u=Depends(auth())): return {k: u[k] for k in ("name", "role", "email") if k in u}

@app.get("/api/v1/config")
def public_config():
    """Public, non-secret settings the UI needs before sign-in. The Supabase anon key is designed to be public."""
    sb = auth_mode() == "supabase"
    config = dict(auth_mode=auth_mode(), supabase_url=os.getenv("SUPABASE_URL") if sb else None, supabase_anon_key=os.getenv("SUPABASE_ANON_KEY") if sb else None,
                  hosted=prov.hosted(), self_approval=self_approval())
    if sb and os.getenv("NEXT_PUBLIC_DEV_SUPABASE_REDIRECT_URL"):
        config["auth_redirect_url"] = os.environ["NEXT_PUBLIC_DEV_SUPABASE_REDIRECT_URL"]
    return config

class DrillIn(BaseModel): pattern: str
@app.post("/api/v1/simulator/drill", status_code=201)
def drill(b: DrillIn, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    """Create a realistic incident from a labelled synthetic scenario and inject the matching fault into the simulator."""
    if b.pattern not in core.PAT: raise HTTPException(422, "Unknown fault pattern")
    scs = [x for x in json.loads((Path(__file__).resolve().parent.parent / "data" / "scenarios.json").read_text()) if x["expected_pattern"] == b.pattern]
    sc = random.choice(scs)
    inc = create_incident(IncidentIn(title=sc["title"], description=sc["description"], service=sc["service"], logs=sc["logs"], source="alert"), db, u)
    sim = load_sim(db, u["owner"]); sim.inject(sc["service"], b.pattern); save_sim(db, u["owner"], sim); audit(db, inc["id"], "simulator", "Fault injected", dict(service=sc["service"], pattern=b.pattern)); db.commit()
    return inc

@app.post("/api/v1/incidents/{id}/auto-respond")
def auto_respond(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    """Collect evidence, diagnose, plan, request approval for corrective actions, and verify recovery."""
    get_inc(db, id, u); analyse(id, db, u); classify(id, db, u); root_cause(id, db, u); remediation_plan(id, db, u)
    for r in list(db.scalars(select(Remediation).where(Remediation.incident_id == id, Remediation.status == "proposed"))):
        execute(r.id, Response(), db, u)
    waiting = db.scalar(select(func.count(Remediation.id)).where(Remediation.incident_id == id, Remediation.status == "awaiting_approval"))
    v = None
    if not waiting: v = verify(id, db, u)["result"]
    msg = f"{waiting} corrective action(s) are waiting for human approval" if waiting else f"Verification: {v.replace('_', ' ')}"
    return dict(message=msg, awaiting_approval=waiting, verification=v)

STATIC = Path(__file__).resolve().parent.parent.parent / "public"
if STATIC.exists() and not os.getenv("VERCEL"):
    from fastapi.responses import FileResponse
    @app.get("/auth/callback")
    def auth_callback(): return FileResponse(STATIC / "index.html")
    app.mount("/", StaticFiles(directory=STATIC, html=True), name="ui")   # must stay last
