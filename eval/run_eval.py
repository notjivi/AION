import json
from pathlib import Path
from aion.core import ivanti_case,synthetic_case
def main():
    data=json.loads(Path("eval/test_data.json").read_text()); rows=[]
    for s in data["scenarios"]:
        r=ivanti_case(s.get("a",True),s.get("b",True),s.get("patched",False),s.get("evidence",True))
        rows.append({"id":s["id"],"expected":s["expected"],"actual":r["verdict"],"correct":r["verdict"]==s["expected"]})
    n=len(rows); correct=sum(x["correct"] for x in rows)
    result={"evaluation":"deterministic fixture; not live LLM benchmark","test_count":n,"correct":correct,"decision_accuracy":correct/n,"semantic_hallucination_metrics":"not independently measured","synthetic_active_control":synthetic_case(control_active=True)["verdict"],"rows":rows}
    Path("eval/results.json").write_text(json.dumps(result,indent=2)); print(json.dumps(result,indent=2))
if __name__=="__main__": main()
