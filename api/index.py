"""Vercel entrypoint: exposes the FastAPI ASGI app. Static UI is served from /public by Vercel's CDN."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))
from app.main import app  # noqa: E402,F401
