import json, threading, uuid, http.server, urllib.parse
USERS, TOK, REF = {}, {}, {}
def mk(email):
    at, rt = "at-"+uuid.uuid4().hex, "rt-"+uuid.uuid4().hex; TOK[at] = email; REF[rt] = email
    return dict(access_token=at, refresh_token=rt, token_type="bearer", user=dict(id=USERS[email]["id"], email=email))
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, obj):
        b = json.dumps(obj).encode(); self.send_response(code)
        for k, v in [("Content-Type","application/json"),("Access-Control-Allow-Origin","*"),("Access-Control-Allow-Headers","*"),("Access-Control-Allow-Methods","*"),("Content-Length",str(len(b)))]: self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def do_OPTIONS(self): self._send(200, {})
    def do_GET(self):
        if self.path.startswith("/auth/v1/user"):
            e = TOK.get((self.headers.get("Authorization") or "").replace("Bearer ", ""))
            if self.headers.get("apikey") != "anon-key" or not e: return self._send(401, {"msg": "invalid"})
            return self._send(200, {"id": USERS[e]["id"], "email": e, "app_metadata": {}})
        self._send(404, {})
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}"); p = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(p.query)
        if p.path == "/auth/v1/signup":
            e = body["email"]
            if e in USERS: return self._send(422, {"msg": "User already registered"})
            USERS[e] = dict(pw=body["password"], id=str(uuid.uuid5(uuid.NAMESPACE_DNS, e))); return self._send(200, mk(e))
        if p.path == "/auth/v1/token":
            if q.get("grant_type") == ["password"]:
                u = USERS.get(body.get("email"))
                if not u or u["pw"] != body.get("password"): return self._send(400, {"error_description": "Invalid login credentials"})
                return self._send(200, mk(body["email"]))
            if q.get("grant_type") == ["refresh_token"]:
                e = REF.get(body.get("refresh_token"))
                return self._send(200, mk(e)) if e else self._send(400, {"error_description": "Invalid Refresh Token"})
        self._send(404, {})
def start(port): s = http.server.ThreadingHTTPServer(("127.0.0.1", port), H); threading.Thread(target=s.serve_forever, daemon=True).start(); return s
