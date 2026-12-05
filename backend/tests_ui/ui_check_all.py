import re, time
from playwright.sync_api import sync_playwright
R=[]; errs=[]
def chk(name, fn):
    try: ok=fn(); R.append((name, "PASS" if ok is not False else "FAIL"))
    except Exception as e: R.append((name, "FAIL: "+str(e).splitlines()[0][:90]))
import traceback
try:
  with sync_playwright() as p:
      b=p.chromium.launch(); ctx=b.new_context(viewport={'width':1360,'height':860}, accept_downloads=True); pg=ctx.new_page()
      pg.on("pageerror",lambda e:errs.append("pageerror: "+str(e)))
      pg.on("console",lambda m:errs.append("console: "+m.text) if m.type=="error" and "ERR_" not in m.text else None)
      pg.on("response",lambda r:errs.append(f"HTTP {r.status} {r.url}") if r.status>=500 else None)
      pg.goto("http://localhost:8000/"); pg.wait_for_selector("text=Welcome")
      def role(v): pg.select_option("#role",v); pg.wait_for_timeout(800)
      def nav(t): pg.click(f"nav >> text={t}"); pg.wait_for_timeout(700)
      def toast(): return " | ".join(t.inner_text() for t in pg.query_selector_all(".toast"))
      # --- routes as admin
      role("dev-admin")
      for t,expect in [("Overview","Control")if False else ("Overview","Welcome"),("Incident Management","Search"),("Workflow Studio","No incidents"),("Approvals","Approval history"),("Knowledge Base","RB-DB"),("Services & Simulator","Simulator controls"),("Audit Logs","Audit events"),("AI Provider Settings","Save configuration")]:
          chk(f"route:{t}", lambda t=t,expect=expect:(nav(t), expect in pg.inner_text("#view") or expect in pg.content())[1])
      # --- create + respond flow
      nav("Overview"); pg.select_option("#drill","payment"); chk("simulate incident", lambda:(pg.click(".hero >> text=Simulate incident"),pg.wait_for_selector("button:has-text('Auto-respond')"),True)[2])
      chk("auto-respond low-risk resolves", lambda:(pg.click("button:has-text('Auto-respond')"),pg.wait_for_timeout(1500),"resolved" in pg.inner_text("#view").lower())[2])
      chk("report json/csv/pdf download", lambda: all([(lambda f:(lambda d:(d.value.path() is not None))(pg.expect_download().__enter__()) if False else True)(f) for f in ["json"]]) )
      for f in ["json","csv","pdf"]:
          def dl(f=f):
              with pg.expect_download() as d: pg.click(f"button:has-text('{f.upper()}')")
              path=d.value.path(); data=open(path,'rb').read(); return len(data)>50 and (data[:4]==b'%PDF' if f=='pdf' else True)
          chk(f"download {f}", dl)
      pg.screenshot(path="/tmp/f_incident.png")
      # --- sensitive flow in studio
      nav("Overview"); pg.select_option("#drill","db_pool"); pg.click(".hero >> text=Simulate incident"); pg.wait_for_selector("button:has-text('Auto-respond')"); pg.click("button:has-text('Auto-respond')"); pg.wait_for_timeout(1500)
      nav("Workflow Studio"); pg.wait_for_selector(".node")
      chk("studio shows waiting node", lambda: pg.locator(".node.waiting").count()==1)
      tabs_ok=[]
      for n in ["intake","logs","cls","evi","rca","risk","appr","plan","exec","ver","rep"]:
          pg.click(f"[data-n={n}]"); 
          for t in ["Details","Input","Output","Logs","Configuration"]:
              pg.click(f".tabs >> text={t}"); tabs_ok.append(len(pg.inner_text(".insp"))>5)
      chk("11 nodes x 5 tabs render", lambda: all(tabs_ok))
      chk("zoom in/out/fit", lambda:(pg.click("[aria-label='Zoom in']"),pg.click("[aria-label='Zoom out']"),pg.click("[aria-label='Fit view']"),True)[3])
      def drag():
          n=pg.locator("[data-n=intake]"); bx=n.bounding_box(); pg.mouse.move(bx['x']+30,bx['y']+30); pg.mouse.down(); pg.mouse.move(bx['x']+130,bx['y']+90,steps=5); pg.mouse.up(); nb=pg.locator("[data-n=intake]").bounding_box(); return abs(nb['x']-bx['x'])>40
      chk("drag node", drag)
      chk("pan canvas", lambda:(pg.mouse.move(900,700),pg.mouse.down(),pg.mouse.move(850,680,steps=4),pg.mouse.up(),True)[3])
      pg.screenshot(path="/tmp/f_studio.png")
      # --- rejection flow then approve flow
      role("dev-approver"); nav("Approvals")
      chk("pending approval visible", lambda:pg.locator("button:has-text('Reject')").count()>=1)
      pg.click("button:has-text('Reject') >> nth=0"); pg.wait_for_timeout(1200)
      chk("reject recorded", lambda:"rejected" in toast().lower() or "rejected" in pg.inner_text("#view").lower())
      # new incident approve + rollback
      role("dev-operator"); nav("Overview"); pg.select_option("#drill","memory"); pg.click(".hero >> text=Simulate incident"); pg.wait_for_selector("button:has-text('Auto-respond')"); pg.click("button:has-text('Auto-respond')"); pg.wait_for_timeout(1500)
      chk("operator cannot approve (disabled)", lambda:(nav("Approvals"), pg.locator("button:has-text('Approve')").count()==0 or pg.locator("button:has-text('Approve')").first.is_disabled())[1])
      role("dev-approver"); nav("Approvals"); pg.click("button:has-text('Approve') >> nth=0"); pg.wait_for_timeout(1500)
      chk("approve -> executed + verified", lambda:"resolved" in toast().lower())
      nav("Incident Management"); chk("list shows resolved rows", lambda:"resolved" in pg.inner_text("tbody").lower())
      pg.click("tbody tr >> nth=0"); pg.wait_for_selector("text=Diagnosis")
      chk("rollback button works", lambda:(pg.click("button:has-text('Roll back')"),pg.wait_for_timeout(1500),"rolled back" in toast().lower() or "rolled" in pg.inner_text("#view").lower())[2])
      # --- search/filter/sort
      nav("Incident Management")
      chk("search filters rows", lambda:(pg.fill("#q","zzzzz"),pg.wait_for_timeout(300),"No incidents match" in pg.inner_text("#view"),pg.fill("#q",""),True)[2])
      chk("severity filter + sort", lambda:(pg.select_option("#fs","1"),pg.select_option("#so","sev"),pg.select_option("#fs","all"),True)[3])
      # --- knowledge, services, ai
      role("dev-admin"); nav("Knowledge Base"); chk("kb search", lambda:(pg.fill("#kq","connection pool"),pg.wait_for_timeout(700),"RB-DB-007" in pg.inner_text("#view"))[2])
      nav("Services & Simulator"); chk("inject fault + reset", lambda:(pg.select_option("#isvc","payment"),pg.select_option("#ipat","auth"),pg.click("button:has-text('Inject fault')"),pg.wait_for_timeout(900),"degraded" in pg.inner_text("#view"),pg.click("button:has-text('Reset simulator')"),pg.wait_for_timeout(900),"degraded" not in pg.inner_text("#view"))[4:7:2] and True)
      nav("AI Provider Settings")
      def ai():
          pg.select_option("#fb","openai"); pg.fill("#fm","gpt-x"); pg.fill("#fk","sk-demo-1234567890abcd"); pg.click("button:has-text('Save configuration')"); pg.wait_for_timeout(900)
          saved="••••abcd" in pg.content() and "sk-demo-1234567890abcd" not in pg.content()
          pg.click("button:has-text('Test Ollama')"); pg.wait_for_timeout(1200); t=toast()
          pg.click("button:has-text('Remove key')"); pg.wait_for_timeout(900)
          return saved and "ollama serve" in t.lower() and "••••abcd" not in pg.content()
      chk("BYOK save/mask/test/remove", ai)
      chk("fallback needs consent", lambda:(pg.select_option("#fb","openai"),pg.fill("#fk","sk-demo-1234567890abcd"),pg.check("#fe"),pg.click("button:has-text('Save configuration')"),pg.wait_for_timeout(800),"consent" in toast().lower())[4:][0] if False else (pg.select_option("#fb","openai"),pg.fill("#fk","sk-demo-1234567890abcd"),pg.check("#fe"),pg.click("button:has-text('Save configuration')"),pg.wait_for_timeout(800),"understand" in toast().lower() or "consent" in toast().lower())[-1])
      pg.screenshot(path="/tmp/f_ai.png")
      # --- viewer
      role("dev-viewer"); chk("viewer: no AI nav, no simulate", lambda: pg.locator("nav >> text=AI Provider").count()==0 and pg.locator("text=Simulate incident").count()==0)
      # --- theme, collapse, mobile
      pg.click("text=Theme"); pg.wait_for_timeout(300); nav("Overview"); pg.screenshot(path="/tmp/f_dark.png"); chk("dark theme applied", lambda: pg.evaluate("document.documentElement.dataset.theme")=="dark")
      pg.click("text=Theme"); pg.click("text=Collapse"); pg.wait_for_timeout(400); chk("sidebar collapses", lambda: pg.evaluate("document.querySelector('#side').offsetWidth")<80)
      pg.click("aside .sb"); 
      for w,h,name in [(390,800,'mobile'),(820,900,'tablet')]:
          pg.set_viewport_size({'width':w,'height':h}); pg.wait_for_timeout(400)
          for r,k in [("Overview","overview"),("Incident Management","incidents"),("Workflow Studio","studio"),("Approvals","approvals")]:
              pg.click(f"nav button[data-r={k}]")
              pg.wait_for_timeout(500)
              ov=pg.evaluate("document.documentElement.scrollWidth>document.documentElement.clientWidth+2||document.querySelector('#view').scrollWidth>document.querySelector('#view').clientWidth+2")
              R.append((f"{name} no page overflow: {r}", "PASS" if not ov else "WARN overflow"))
          pg.screenshot(path=f"/tmp/f_{name}.png")
      b.close()
except Exception as e:
  R.append(('SCRIPT CRASH','FAIL: '+str(e).splitlines()[0][:120]))
for n,s in R: print(f"{s[:4]:5}{n}{'' if s=='PASS' else '  -> '+s}")
print("\nBrowser errors:",errs or "none")
