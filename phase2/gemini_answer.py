"""Natural language, evidence-bounded answers for paired graph-context review."""
import json
import os
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from aion.config import load_local_env, offline_mode


def _models():
    load_local_env()
    primary = os.getenv("GEMINI_MODEL", "gemini-3.8-flash").strip()
    fallbacks = [name.strip() for name in os.getenv("GEMINI_FALLBACK_MODELS", "gemini-3.7-flash,gemini-3.6-flash,gemini-3.5-flash-lite").split(",") if name.strip()]
    return list(dict.fromkeys(([primary] if primary else []) + fallbacks))


def answer(question, scan, include_graph):
    """Answer from retrieved scan facts; graph context is added only for the second view."""
    load_local_env()
    if offline_mode():
        return {"status": "OFFLINE", "message": "Gemini is unavailable while offline mode is enabled."}
    key = os.getenv("GEMINI_API_KEY")
    if not key:
        return {"status": "NOT_CONFIGURED", "message": "Configure GEMINI_API_KEY to request an answer."}

    vulnerabilities = scan.get("vulnerabilities", [])
    base = [{
        "id": v.get("id"), "cve_ids": v.get("cve_ids", []),
        "severity": v.get("severity_label", "UNKNOWN"),
        "summary": v.get("summary", ""), "details": str(v.get("details", ""))[:700],
        "osv_evidence_id": v.get("evidence_id"),
        "matches": [{"package": m.get("name"), "version": m.get("version"), "manifest": m.get("source_file"), "fixed_versions": m.get("fixed_versions", [])} for m in v.get("matches", [])[:10]],
        "references": v.get("references", [])[:4],
    } for v in vulnerabilities[:40]]
    payload = {"question": question[:1000], "advisories": base}
    if include_graph:
        graph = scan.get("graph") or {}
        payload["knowledge_graph"] = {
            "nodes": [{k: n.get(k) for k in ("id", "type", "label", "path", "source")} for n in graph.get("nodes", [])[:250]],
            "relationships": [{k: e.get(k) for k in ("from", "to", "type", "label", "status", "source_file", "evidence_ids", "impact_level")} for e in graph.get("edges", [])[:500]],
            "graph_backend": graph.get("backend"),
            "topology_note": (scan.get("scenario") or {}).get("note", ""),
        }

    context_instruction = (
        "Use the supplied repository advisory records only. Answer the user's question in natural, direct language, usually two to four sentences. "
        "Tie factual claims to supplied IDs in square brackets, such as [GHSA-...]. Do not invent exploitability, traffic flow, controls, impacts, "
        "or source citations. Clearly say what the records cannot establish. Avoid boilerplate and avoid pretending to have run tests or inspected runtime behavior. "
        "For the graph-context answer, distinguish declared topology from observed deployment reachability and distinguish quarantined MAY_ENABLE proposals from verified facts. "
        "If evidence does not support a combined impact, say that plainly. Return only the answer text.\n\n"
        + ("This view includes the current graph projection. Use its actual nodes and relationships; do not infer missing edges.\n" if include_graph else "This view has no component relationships or graph context. Do not imply that such relationships are known.\n")
        + "Retrieved data:\n" + json.dumps(payload, ensure_ascii=False)[:24000]
    )
    models = _models()
    if not models:
        return {"status": "NOT_CONFIGURED", "message": "No Gemini models are configured."}
    attempts = []
    for model in models:
        req = Request(
            f"https://generativelanguage.googleapis.com/v1beta/models/{quote(model, safe='')}:generateContent",
            data=json.dumps({"contents": [{"role": "user", "parts": [{"text": context_instruction}]}], "generationConfig": {"temperature": 0.15, "maxOutputTokens": 350}}).encode(),
            headers={"Content-Type": "application/json", "x-goog-api-key": key}, method="POST")
        try:
            with urlopen(req, timeout=30) as response:
                data = json.loads(response.read())
            text = "".join(part.get("text", "") for part in data["candidates"][0]["content"]["parts"] if isinstance(part, dict)).strip()
            if not text:
                return {"status": "EMPTY_RESPONSE", "message": "Gemini returned an empty answer."}
            return {"status": "COMPLETE", "model": model, "answer": text}
        except HTTPError as exc:
            raw = exc.read(1000).decode("utf-8", "replace")
            try:
                err = json.loads(raw).get("error", {})
            except (json.JSONDecodeError, AttributeError):
                err = {}
            detail = str(err.get("message") or raw)[:300]
            overloaded = exc.code == 503 or str(err.get("status", "")).upper() == "UNAVAILABLE" or "high demand" in detail.lower() or "overloaded" in detail.lower()
            attempts.append(model)
            if overloaded and model != models[-1]:
                continue
            if overloaded:
                return {"status": "UNAVAILABLE", "message": "Gemini is busy across the configured models. Try again later.", "attempted_models": attempts}
            return {"status": "ERROR", "message": f"Gemini request failed ({exc.code}): {detail}", "attempted_models": attempts}
        except (URLError, TimeoutError, KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
            attempts.append(model)
            if model != models[-1]:
                continue
            return {"status": "UNAVAILABLE", "message": "No configured Gemini model returned a usable answer. Try again later.", "attempted_models": attempts, "detail": type(exc).__name__}
    return {"status": "UNAVAILABLE", "message": "No configured Gemini model returned a usable answer."}
