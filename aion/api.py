from http.server import BaseHTTPRequestHandler,HTTPServer
from urllib.parse import urlparse,parse_qs
import json
import os
from pathlib import Path
from .core import ivanti_case,synthetic_case,resolve_context,simulate_patch
from phase2.gemini_proposer import configured,propose
from phase2.gemini_answer import answer as answer_with_gemini
from phase2.quarantine_gate import validate as validate_proposal
from phase3.counterfactual import evaluate as evaluate_counterfactual
from phase1.repository_workflow import ingest_repository,analyze_repository,public_scan,refresh_repository
from aion import runtime_state
from aion.config import offline_mode
PROJECT_ROOT=Path(__file__).resolve().parents[1]
class H(BaseHTTPRequestHandler):
 def send(self,obj,status=200):
  b=json.dumps(obj,indent=2).encode(); self.send_response(status); self.send_header("Content-Type","application/json; charset=utf-8"); self.send_header("Access-Control-Allow-Origin","*"); self.send_header("Access-Control-Allow-Methods","GET, POST, OPTIONS"); self.send_header("Access-Control-Allow-Headers","Content-Type"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
 def do_OPTIONS(self):
  self.send_response(204); self.send_header("Access-Control-Allow-Origin","*"); self.send_header("Access-Control-Allow-Methods","GET, POST, OPTIONS"); self.send_header("Access-Control-Allow-Headers","Content-Type"); self.end_headers()
 def send_page(self,name):
  page=PROJECT_ROOT/name
  if not page.is_file(): return self.send({"error":"page not found"},404)
  b=page.read_bytes(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
 def do_GET(self):
  u=urlparse(self.path); q=parse_qs(u.query)
  if u.path in ("/","/dashboard.html"): return self.send_page("dashboard.html")
  if u.path=="/gemini.html": return self.send_page("gemini.html")
  if u.path=="/ontology.html": return self.send_page("ontology.html")
  if u.path=="/api/health": return self.send({"status":"ok","mode":"offline_fixture" if offline_mode() else "live_capable","gemini_configured":configured()})
  if u.path=="/api/gemini/status": return self.send({"configured":configured(),"models":"GEMINI_MODEL then GEMINI_FALLBACK_MODELS (new Gemini Flash models)","role":"untrusted proposal generation only"})
  if u.path=="/api/ivanti": return self.send(ivanti_case(q.get("a",["1"])[0]=="1",q.get("b",["1"])[0]=="1",q.get("patched",["0"])[0]=="1",q.get("evidence",["1"])[0]=="1"))
  if u.path=="/api/synthetic": return self.send(synthetic_case(q.get("a",["1"])[0]=="1",q.get("b",["1"])[0]=="1",q.get("control",["0"])[0]=="1",q.get("evidence",["1"])[0]=="1",q.get("compatible",["1"])[0]=="1"))
  if u.path=="/api/context": return self.send(resolve_context(q.get("q",[""])[0]))
  if u.path=="/api/patch": return self.send(simulate_patch(q.get("chain",["ivanti"])[0],q.get("vuln",["CVE-2024-21887"])[0]))
  if u.path=="/api/counterfactual":
   budget=int(q.get("budget",["30"])[0])
   return self.send(evaluate_counterfactual([{"id":"restore-verified-control","verified_fix":True,"downtime":30,"max_downtime":budget,"cost":0,"max_cost":0}]))
  if u.path=="/api/github/current": return self.send(public_scan())
  if u.path=="/api/github/graph": return self.send(runtime_state.SCAN.get("graph",{"nodes":[],"edges":[],"backend":"none"}) if runtime_state.SCAN else {"nodes":[],"edges":[],"backend":"none"})
  return self.send({"error":"not found"},404)
 def do_POST(self):
  route=urlparse(self.path).path
  if route not in ("/api/propose","/api/quarantine","/api/github/ingest","/api/github/analyze","/api/github/refresh","/api/github/compare"): return self.send({"error":"not found"},404)
  try:
   length=int(self.headers.get("Content-Length","0"))
   if length>20000: return self.send({"error":"request too large"},413)
   body=json.loads(self.rfile.read(length) or b"{}")
   if route=="/api/github/compare":
    scan=runtime_state.SCAN
    question=body.get("question", "")
    if not scan: return self.send({"error":"Scan a repository before comparing answers."},409)
    if not isinstance(question,str) or not question.strip(): return self.send({"error":"question is required"},400)
    question=question.strip()
    without=answer_with_gemini(question,scan,False)
    if without.get("status")!="COMPLETE": return self.send({"status":without.get("status"),"without_graph":without,"with_graph":None})
    with_graph=answer_with_gemini(question,scan,True)
    return self.send({"status":"COMPLETE" if with_graph.get("status")=="COMPLETE" else with_graph.get("status"),"question":question,"without_graph":without,"with_graph":with_graph})
   if route=="/api/github/refresh":
    try:return self.send(refresh_repository())
    except ValueError as e:return self.send({"error":str(e)},409)
    except RuntimeError as e:return self.send({"error":str(e)},502)
   if route=="/api/github/ingest":
    repo_url=body.get("repo_url","");branch=body.get("branch");path_prefix=body.get("path_prefix")
    if not isinstance(repo_url,str) or (branch is not None and not isinstance(branch,str)) or (path_prefix is not None and not isinstance(path_prefix,str)): return self.send({"error":"repo_url, optional branch, and optional path_prefix must be strings"},400)
    try:return self.send(ingest_repository(repo_url,branch,path_prefix))
    except ValueError as e:return self.send({"error":str(e)},400)
    except RuntimeError as e:return self.send({"error":str(e)},502)
   if route=="/api/github/analyze":
    try:return self.send(analyze_repository(propose))
    except ValueError as e:return self.send({"error":str(e)},409)
   if urlparse(self.path).path=="/api/quarantine":
    return self.send(validate_proposal(body.get("proposal",{}),{"CVE-2023-46805","CVE-2024-21887","SIM-VULN-001","SIM-VULN-002"},{"CERT-EU-2024-004","NVD-CVE-2023-46805","NVD-CVE-2024-21887","NCSC-IVANTI","SYNTHETIC-RULESET-1"}))
   text=body.get("text","")
   if not isinstance(text,str) or not text.strip(): return self.send({"error":"text is required"},400)
   return self.send(propose(text,body.get("known_entities",[]),body.get("known_evidence",[])))
  except (ValueError,TypeError,json.JSONDecodeError): return self.send({"error":"invalid JSON request"},400)
 def log_message(self,*args): pass
def main():
 port=int(os.getenv("AION_PORT","8000"))
 print(f"AION API: http://127.0.0.1:{port}"); HTTPServer(("127.0.0.1",port),H).serve_forever()
if __name__=="__main__": main()
