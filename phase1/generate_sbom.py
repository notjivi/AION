import json,sys
from pathlib import Path
from .parse_manifests import parse_requirements
def generate(path):
    deps=parse_requirements(path)
    return {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":d["name"],"version":d["version"] or "UNKNOWN","purl":"pkg:pypi/"+d["name"]+("@"+d["version"] if d["version"] else "")} for d in deps]}
if __name__=="__main__": print(json.dumps(generate(sys.argv[1]),indent=2))
