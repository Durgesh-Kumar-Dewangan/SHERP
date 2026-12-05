from playwright.sync_api import sync_playwright
import json, urllib.request
def api(path,tok="dev-admin"): return json.load(urllib.request.urlopen(urllib.request.Request("http://localhost:8000/api/v1"+path,headers={"Authorization":"Bearer "+tok})))
with sync_playwright() as p:
    b=p.chromium.launch(); pg=b.new_page(viewport={'width':1360,'height':860}); pg.goto("http://localhost:8000/"); pg.wait_for_selector("text=Welcome")
    pg.select_option("#role","dev-admin"); pg.wait_for_timeout(800)
    T=lambda: [t.inner_text() for t in pg.query_selector_all(".toast")][-1:]
    # services: inject must hit the selected service + fault
    pg.click("nav >> text=Services & Simulator"); pg.wait_for_selector("#isvc"); pg.select_option("#isvc","payment"); pg.select_option("#ipat","auth"); pg.click("button:has-text('Inject fault')"); pg.wait_for_timeout(1200)
    st=api("/simulator/state"); print("inject payment/auth ->", st["payment"]["fault"], "| purchase-order untouched:", st["purchase-order"]["fault"] is None)
    pg.click("button:has-text('Reset simulator')"); pg.wait_for_timeout(1000); print("after reset payment fault:", api("/simulator/state")["payment"]["fault"])
    # AI settings
    pg.click("nav >> text=AI Provider Settings"); pg.wait_for_selector("#fk")
    pg.select_option("#fb","openai"); pg.fill("#fm","gpt-x"); pg.fill("#fk","sk-demo-1234567890abcd"); pg.check("#fe")
    pg.click("button:has-text('Save configuration')"); pg.wait_for_timeout(1200)
    print("no-consent toast:", T(), "| form kept:", pg.input_value("#fk")=="sk-demo-1234567890abcd" and pg.input_value("#fb")=="openai" and pg.is_checked("#fe"))
    pg.check("#fc"); pg.click("button:has-text('Save configuration')"); pg.wait_for_timeout(1300)
    s=api("/ai/settings"); print("saved:", T(), "| fallback:", s["fallback"], "| enabled:", s["fallback_enabled"], "| cred masked:", [c["masked"] for c in s["credentials"]], "| status:", s["fallback_status"])
    dom=pg.content(); print("masked shown:", "••••abcd" in dom, "| raw key in DOM:", "sk-demo-1234567890abcd" in dom, "| key field empty:", pg.input_value("#fk")=="")
    pg.click("button:has-text('Test Ollama')"); pg.wait_for_timeout(1200); print("ollama test:", T())
    pg.click("button:has-text('Test fallback')"); pg.wait_for_timeout(2500); print("fallback test:", T())
    pg.click("button:has-text('Remove key')"); pg.wait_for_timeout(1200); s=api("/ai/settings"); print("removed:", s["credentials"]==[], "| fallback auto-disabled:", s["fallback_enabled"] is False)
    pg.screenshot(path="/tmp/ai_final.png"); b.close()
