from pathlib import Path
import re
def parse_requirements(path):
    out=[]
    for line in Path(path).read_text().splitlines():
        line=line.split("#",1)[0].strip()
        m=re.match(r"([A-Za-z0-9_.-]+)\s*(?:==\s*([^;\s]+))?",line) if line and not line.startswith(("-","http")) else None
        if m: out.append({"name":m.group(1).lower().replace("_","-"),"version":m.group(2),"source":Path(path).name})
    return out
