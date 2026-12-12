import os
from pathlib import Path

PROJECT_ROOT=Path(__file__).resolve().parents[1]
def load_local_env():
    env_file=PROJECT_ROOT/".env"
    if not env_file.is_file(): return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line=line.strip()
        if not line or line.startswith("#") or "=" not in line: continue
        key,value=line.split("=",1)
        os.environ.setdefault(key.strip(),value.strip().strip("\"'"))

def offline_mode():
    load_local_env()
    return os.getenv("AION_OFFLINE_MODE","false").strip().lower() in {"1","true","yes","on"}
