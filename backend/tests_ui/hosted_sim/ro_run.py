"""Run uvicorn with a hard read-only guard: any attempt to write/create/delete inside /tmp/ro raises PermissionError (like Vercel's read-only deployment filesystem)."""
import sys, os
BLOCK = "/tmp/ro"
def guard(ev, a):
    try:
        if ev == "open":
            path, mode, flags = a
            if isinstance(path, (str, bytes)):
                p = os.path.abspath(os.fsdecode(path))
                w = (isinstance(mode, str) and any(c in mode for c in "wax+")) or (isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT))
                if w and p.startswith(BLOCK): raise PermissionError(f"read-only filesystem: {p}")
        elif ev in ("os.mkdir", "os.remove", "os.rename", "os.rmdir"):
            p = os.path.abspath(os.fsdecode(a[0]))
            if p.startswith(BLOCK): raise PermissionError(f"read-only filesystem: {p}")
    except PermissionError: raise
    except Exception: pass
sys.addaudithook(guard)
sys.path.insert(0, os.getcwd())
import uvicorn
uvicorn.run(sys.argv[1], port=int(sys.argv[2]), log_level="warning")
