"""Gemini can suggest candidate security relationships; output stays untrusted."""
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from aion.config import load_local_env,offline_mode

def _load_local_env():
    """Compatibility wrapper for the shared local configuration loader."""
    load_local_env()

def configured():
    _load_local_env()
    return bool(os.getenv("GEMINI_API_KEY")) and not offline_mode()

def propose(text, known_entities=None, known_evidence=None):
    """Return a quarantined proposal. It cannot update facts or issue a verdict."""
    _load_local_env()
    if offline_mode(): return {"mode":"offline_fixture","proposal":None,"trusted_graph_write":False,"note":"AION_OFFLINE_MODE is enabled."}
    key=os.getenv("GEMINI_API_KEY")
    if not key:
        return {"mode":"offline_fixture","proposal":None,"trusted_graph_write":False,"note":"Set GEMINI_API_KEY in environment or local .env to enable Gemini."}
    primary=os.getenv("GEMINI_MODEL","gemini-3.8-flash").strip()
    fallback_text=os.getenv("GEMINI_FALLBACK_MODELS","gemini-3.7-flash,gemini-3.6-flash,gemini-3.5-flash-lite")
    fallback=[item.strip() for item in fallback_text.split(",") if item.strip()]
    models=list(dict.fromkeys(([primary] if primary else [])+fallback))
    entities=sorted(set(known_entities or []))
    evidence=sorted(set(known_evidence or []))
    prompt=("You are an untrusted semantic extraction component for AION. Return JSON only as "
      '{"candidates":[{"subject":"","predicate":"MAY_ENABLE","object":"","evidence_ids":[],"statement":"","impact_level":"LOW|MODERATE|HIGH","impact_summary":""}]} . '
      "Only propose MAY_ENABLE between two distinct known vulnerability IDs and cite only supplied evidence IDs. "
      "Estimate combined scenario impact from the supplied advisory and demo-topology text, not from CVSS alone. "
      "Do not claim reachability or exploitability as fact. Do not infer that a claim is true. No final verdicts, no new entity IDs, no new evidence IDs.\n"
      f"Known entity IDs: {json.dumps(entities)}\nKnown evidence IDs: {json.dumps(evidence)}\n"
      f"Untrusted source text (max 12000 chars):\n{text[:12000]}")
    payload={"contents":[{"role":"user","parts":[{"text":prompt}]}],"generationConfig":{"responseMimeType":"application/json","temperature":0}}
    attempts=[]
    for model in models:
        req=Request(f"https://generativelanguage.googleapis.com/v1beta/models/{quote(model,safe='')}:generateContent",data=json.dumps(payload).encode(),headers={"Content-Type":"application/json","x-goog-api-key":key},method="POST")
        try:
            with urlopen(req,timeout=30) as response: data=json.loads(response.read())
            break
        except HTTPError as e:
            # Never include request headers or API key in error text.
            raw=e.read(1000).decode("utf-8","replace")
            try: err=json.loads(raw).get("error",{})
            except (json.JSONDecodeError,AttributeError): err={}
            detail=str(err.get("message") or raw)[:500]
            overloaded=e.code==503 or str(err.get("status","")).upper()=="UNAVAILABLE" or "high demand" in detail.lower() or "overloaded" in detail.lower()
            attempts.append({"model":model,"status_code":e.code,"detail":detail})
            if overloaded and model!=models[-1]: continue
            if overloaded:
                names=", ".join(item["model"] for item in attempts)
                return {"mode":"gemini_unavailable","status_code":e.code,"attempted_models":[item["model"] for item in attempts],"detail":f"Gemini is experiencing high demand across the configured models ({names}). No candidate links were generated. Please retry later.","trusted_graph_write":False}
            return {"mode":"gemini_error","status_code":e.code,"attempted_models":[item["model"] for item in attempts],"detail":detail,"trusted_graph_write":False}
        except (URLError,TimeoutError) as e:
            # A timed-out model did not produce a usable response; advance through
            # the configured list just as we do for capacity errors.
            attempts.append({"model":model,"detail":f"{type(e).__name__}: {str(e)[:180]}"})
            if model!=models[-1]: continue
            names=", ".join(item["model"] for item in attempts)
            return {"mode":"gemini_unavailable","attempted_models":[item["model"] for item in attempts],"detail":f"None of the configured Gemini models returned a response ({names}). No candidate links were generated. Please retry later.","trusted_graph_write":False}
    else:
        return {"mode":"gemini_unavailable","attempted_models":[],"detail":"No Gemini models are configured. Set GEMINI_MODEL or GEMINI_FALLBACK_MODELS.","trusted_graph_write":False}
    try:
        raw=data["candidates"][0]["content"]["parts"][0]["text"]
        obj=json.loads(raw)
        candidates=obj.get("candidates",[])
        if not isinstance(candidates,list): raise ValueError("candidates must be a list")
    except (KeyError,IndexError,TypeError,json.JSONDecodeError,ValueError):
        return {"mode":"gemini_error","detail":"Gemini response did not match the candidate JSON contract.","trusted_graph_write":False}
    return {"mode":"gemini_live","model":model,"attempted_models":[item["model"] for item in attempts]+[model],"candidates":candidates,"trusted_graph_write":False,"quarantine_required":True,"warning":"Candidate output is untrusted and is not a security verdict."}
