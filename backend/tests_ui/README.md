# Browser checks (manual, need Playwright)
pip install playwright && python -m playwright install chromium
Start the server in one terminal (`uvicorn app.main:app --port 8000`), then run:
- `python tests_ui/ui_check_all.py`  drives every screen and control as all four roles (42 checks, incl. responsive and dark mode)
- `python tests_ui/ui_check_ai.py`   strict check of the AI settings and simulator controls
- hosted_sim/  hosted-mode simulation (see its README)
