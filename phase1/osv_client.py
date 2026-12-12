"""Batch exact-version lookups against the public OSV API."""
import json
from urllib.request import Request,urlopen
from urllib.error import HTTPError,URLError
from urllib.parse import quote

OSV="https://api.osv.dev/v1"
def _post(url,obj):
    req=Request(url,data=json.dumps(obj).encode(),headers={"Content-Type":"application/json","User-Agent":"AION-Veritas/0.2"},method="POST")
    try:
        with urlopen(req,timeout=25) as r:return json.loads(r.read())
    except HTTPError as e: raise RuntimeError(f"OSV returned HTTP {e.code}.")
    except (URLError,TimeoutError) as e: raise RuntimeError(f"OSV unavailable ({type(e).__name__}).")
def query_vulnerabilities(dependencies):
    resolved=[d for d in dependencies if d.get("version")]
    queries=[{"package":{"name":d["name"],"ecosystem":d["ecosystem"]},"version":d["version"]} for d in resolved]
    refs=[]
    for start in range(0,len(queries),100):
        refs.extend(_post(OSV+"/querybatch",{"queries":queries[start:start+100]}).get("results",[]))
    ids=sorted({v.get("id") for result in refs for v in result.get("vulns",[]) if v.get("id")})[:100]
    records=[]
    for vuln_id in ids:
        req=Request(OSV+"/vulns/"+quote(vuln_id,safe=""),headers={"User-Agent":"AION-Veritas/0.2"})
        try:
            with urlopen(req,timeout=20) as r: d=json.loads(r.read())
        except (HTTPError,URLError,TimeoutError): continue
        aliases=d.get("aliases",[]); cves=sorted({x for x in aliases+[vuln_id] if x.startswith("CVE-")})
        evidence_id="OSV-"+vuln_id
        ref_urls=sorted({r.get("url") for r in d.get("references",[]) if r.get("url")})[:12]
        fixed=set(); fix_by_package={}
        for affected in d.get("affected",[]):
            pkg=affected.get("package",{}); key=(str(pkg.get("name","")).lower().replace("_","-"),pkg.get("ecosystem"))
            package_fixed=set()
            for ran in affected.get("ranges",[]):
                for event in ran.get("events",[]):
                    if event.get("fixed"): fixed.add(event["fixed"]);package_fixed.add(event["fixed"])
            if key[0]:fix_by_package[key]=sorted(package_fixed)
        matched=[resolved[i] for i,result in enumerate(refs) if any(v.get("id")==vuln_id for v in result.get("vulns",[])) and i<len(resolved)]
        severity=[]
        for s in d.get("severity",[]):
            score=s.get("score")
            if score: severity.append({"type":s.get("type"),"score":score})
        severity_label=(d.get("database_specific") or {}).get("severity") or (d.get("ecosystem_specific") or {}).get("severity") or "UNKNOWN"
        records.append({"id":vuln_id,"cve_ids":cves,"summary":d.get("summary") or "No summary supplied by OSV.","details":(d.get("details") or "")[:5000],"published":d.get("published"),"modified":d.get("modified"),"withdrawn":d.get("withdrawn"),"severity_label":str(severity_label).upper(),"severity":severity,"fixed_versions":sorted(fixed),"evidence_id":evidence_id,"evidence_url":"https://osv.dev/vulnerability/"+quote(vuln_id,safe=""),"references":ref_urls,"matches":[{"name":x["name"],"ecosystem":x["ecosystem"],"version":x["version"],"source_file":x["source_file"],"fixed_versions":fix_by_package.get((x["name"].lower().replace("_","-"),x["ecosystem"]),[])} for x in matched]})
    # OSV may return both GitHub-reviewed and ecosystem copies of one CVE.
    # Keep one canonical finding while retaining every affected manifest and
    # the alternate evidence record identifiers for provenance.
    severity_rank={"UNKNOWN":0,"LOW":1,"MODERATE":2,"MEDIUM":2,"HIGH":3,"CRITICAL":4}
    merged={}
    for record in records:
        cves=tuple(sorted(record.get("cve_ids") or []))
        key=cves or (record["id"],)
        if key not in merged:
            record["source_records"]=[{"id":record["id"],"evidence_id":record["evidence_id"],"url":record["evidence_url"]}]
            merged[key]=record
            continue
        current=merged[key]
        current["source_records"].append({"id":record["id"],"evidence_id":record["evidence_id"],"url":record["evidence_url"]})
        matches={(m.get("name"),m.get("ecosystem"),m.get("version"),m.get("source_file")):m for m in current["matches"]}
        matches.update({(m.get("name"),m.get("ecosystem"),m.get("version"),m.get("source_file")):m for m in record["matches"]})
        current["matches"]=list(matches.values())
        current["references"]=sorted(set(current["references"]+record["references"]))[:20]
        current["fixed_versions"]=sorted(set(current["fixed_versions"]+record["fixed_versions"]))
        if severity_rank.get(record.get("severity_label","UNKNOWN"),0)>severity_rank.get(current.get("severity_label","UNKNOWN"),0):
            current["severity_label"]=record["severity_label"]
            current["severity"]=record["severity"]
            current["summary"]=record["summary"] or current["summary"]
            current["details"]=record["details"] or current["details"]
    return list(merged.values())
