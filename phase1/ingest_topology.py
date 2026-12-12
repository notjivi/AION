import json,sys
from pathlib import Path
def load(path):
    d=json.loads(Path(path).read_text()); return {"label":d["label"],"service_count":len(d["services"]),"asset_count":len(d["assets"]),"persisted":False}
if __name__=="__main__": print(json.dumps(load(sys.argv[1]),indent=2))
