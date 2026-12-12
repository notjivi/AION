import sys,json
from pathlib import Path
from .parse_manifests import parse_requirements
def ingest(path):
    root=Path(path); deps=[]
    for f in root.rglob("requirements*.txt"): deps.extend(parse_requirements(f))
    return {"repository":root.name,"dependencies":deps,"mode":"local requirements parser; feeds not queried"}
if __name__=="__main__": print(json.dumps(ingest(sys.argv[1]),indent=2))
