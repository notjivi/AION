"""Transparent, uncalibrated screening index; never presented as CVSS or probability."""

SEVERITY_POINTS={"LOW":2,"MODERATE":4,"MEDIUM":4,"HIGH":7,"CRITICAL":10,"UNKNOWN":4}
IMPACT_POINTS={"LOW":4,"MODERATE":8,"MEDIUM":8,"HIGH":12}

def score(findings,hypotheses):
    # Alias records from different OSV feeds collapse to one CVE/dependency pair.
    pairs={}
    for v in findings:
        cves=sorted(v.get("cve_ids") or [])
        canonical=cves[0] if cves else v.get("id")
        weight=SEVERITY_POINTS.get(str(v.get("severity_label") or "UNKNOWN").upper(),SEVERITY_POINTS["UNKNOWN"])
        for m in v.get("matches",[]):
            # Repeated use of the same pinned package across service manifests
            # is graph context, not a new distinct vulnerability/package risk.
            package=(m.get("ecosystem"),str(m.get("name") or "").lower(),m.get("version"))
            identity=package if package[0] and package[1] and package[2] else m.get("dependency_id")
            key=(identity,canonical or v.get("id"))
            pairs[key]=max(pairs.get(key,0),weight)
    base=min(100,sum(pairs.values()))
    links={}
    for h in hypotheses:
        if h.get("gate_status")=="REJECTED": continue
        key=(h.get("subject"),h.get("object"))
        impact=str(h.get("impact_level") or "MODERATE").upper()
        links[key]=max(links.get(key,0),IMPACT_POINTS.get(impact,IMPACT_POINTS["MODERATE"]))
    amplification=sum(links.values())
    preview=min(100,base+amplification)
    return {"name":"AION relative exposure index","base":base,"scenario_preview":preview,"preview_delta":preview-base,"candidate_chain_count":len(links),"amplification_points":amplification,"calibrated":False,"formula":"Baseline: unique affected CVE/package/version pairs weighted LOW=2, MEDIUM=4, HIGH=7, CRITICAL=10; Gemini scenario: +4 LOW, +8 MEDIUM, or +12 HIGH per non-rejected candidate link; capped at 100","warning":"Uncalibrated prioritization aid only. Not CVSS, likelihood, exploitability, or a final security decision. Gemini candidate impact is an unverified scenario input and affects preview only."}
