import json
from datetime import datetime, timezone
from aion.core import digest
from phase1.github_ingest import fetch_repo_manifests
from phase1.osv_client import query_vulnerabilities
from phase1.nvd_client import query_nvd_cves
from phase3.risk_score import score
from graph.neo4j_store import Neo4jGraphStore
from aion import runtime_state
from aion.config import offline_mode
from phase1.github_ingest import IngestError

def _graph(scan):
    nodes=[{"id":scan["repository"]["id"],"type":"SoftwareRepository","label":scan["repository"]["name"]}]
    edges=[]
    manifests={};services={};scenario=scan.get("scenario") or {}
    scenario_services={};scenario_manifest={}
    for item in scenario.get("services",[]):
        sid="SERVICE-"+digest([scan["repository"]["id"],item["id"]])[:16]
        scenario_services[item["id"]]=sid
        manifest=item.get("manifest")
        if manifest: scenario_manifest[manifest]=item
        service_path=(manifest.rsplit("/",1)[0] if "/" in manifest else ".") if manifest else "topology:"+item["id"]
        folder_name=service_path.rsplit("/",1)[-1] if manifest else None
        is_infra=bool(item.get("description")=="Declared in infra_topology.json")
        service_label=folder_name if is_infra and folder_name and folder_name!="." else item.get("name",item["id"])
        description=item.get("description","")
        if is_infra and manifest and item.get("name")!=service_label: description+="; topology name: "+str(item.get("name"))
        services[sid]={"id":sid,"type":"Service","label":service_label,"path":service_path,"description":description}
        nodes.append(services[sid]);edges.append({"from":scan["repository"]["id"],"to":sid,"type":"HAS_SERVICE","source_file":item.get("topology_path",scenario.get("topology_path",scenario.get("path")))})
    for d in scan["dependencies"]:
        source=d.get("source_file") or "unknown-manifest"
        parent=source.rsplit("/",1)[0] if "/" in source else ""
        service_path=parent or "."
        declared=scenario_manifest.get(source)
        service_id=scenario_services.get(declared["id"]) if declared else "SERVICE-"+digest([scan["repository"]["id"],service_path])[:16]
        manifest_id="MANIFEST-"+digest([scan["repository"]["id"],source])[:16]
        if service_id not in services:
            service_label=declared["name"] if declared else (parent.rsplit("/",1)[-1] if parent else "Repository root")
            services[service_id]={"id":service_id,"type":"Service","label":service_label,"path":service_path,"description":declared.get("description","") if declared else ""}
            nodes.append(services[service_id]);edges.append({"from":scan["repository"]["id"],"to":service_id,"type":"HAS_SERVICE"})
        if manifest_id not in manifests:
            manifests[manifest_id]={"id":manifest_id,"type":"Manifest","label":source,"path":source}
            nodes.append(manifests[manifest_id]);edges.append({"from":service_id,"to":manifest_id,"type":"HAS_MANIFEST"})
        nodes.append({"id":d["dependency_id"],"type":"DependencyOccurrence","label":d["name"]+"@"+str(d.get("version") or "unresolved")})
        edges.append({"from":manifest_id,"to":d["dependency_id"],"type":"DECLARES_DEPENDENCY"})
        package_id=d["ecosystem"]+":"+d["name"]
        if not any(n["id"]==package_id for n in nodes): nodes.append({"id":package_id,"type":"Package","label":d["name"]})
        edges.append({"from":d["dependency_id"],"to":package_id,"type":"USES_PACKAGE"})
    for link in scenario.get("connections",[]):
        source=scenario_services.get(link["from"]);target=scenario_services.get(link["to"])
        if source and target:
            edges.append({"from":source,"to":target,"type":"CAN_REACH","status":"DECLARED_TOPOLOGY","label":link.get("label","SCENARIO_PATH"),"description":link.get("description",""),"source_file":link.get("source_file",scenario.get("path")),"protocol":link.get("protocol"),"port":link.get("port")})
    nvd_by_id={r.get("id"):r for r in scan.get("nvd_records",[]) if r.get("id")}
    for v in scan["vulnerabilities"]:
        nodes.append({"id":v["id"],"type":"Vulnerability","label":v["cve_ids"][0] if v.get("cve_ids") else v["id"]})
        for m in v["matches"]:
            edges.append({"from":m["dependency_id"],"to":v["id"],"type":"AFFECTED_BY","evidence_ids":[v["evidence_id"]]})
        nodes.append({"id":v["evidence_id"],"type":"Evidence","label":"OSV source","source":"OSV","url":v.get("evidence_url")})
        edges.append({"from":v["id"],"to":v["evidence_id"],"type":"SUPPORTED_BY"})
        for cve in v.get("cve_ids",[]):
            record=nvd_by_id.get(cve)
            if not record: continue
            evidence_id=record["evidence_id"]
            nodes.append({"id":evidence_id,"type":"Evidence","label":"NVD "+cve,"source":"NVD","url":record.get("url"),"modified":record.get("last_modified")})
            edges.append({"from":v["id"],"to":evidence_id,"type":"SUPPORTED_BY"})
    for h in scan.get("hypotheses",[]):
        if h["gate_status"]!="REJECTED": edges.append({"from":h["subject"],"to":h["object"],"type":"MAY_ENABLE","status":"QUARANTINED","proposal_id":h["proposal_id"],"evidence_ids":h.get("evidence_ids",[]),"impact_level":h.get("impact_level","MODERATE"),"impact_summary":h.get("impact_summary","")})
    return {"nodes":nodes,"edges":edges,"backend":"in-memory dashboard projection"}

def _mitigations(findings):
    # One actionable fix per affected package/version/advisory. A package used
    # by several services should not produce identical duplicate fix cards.
    grouped={}
    for v in findings:
        for m in v.get("matches",[]):
            key=(v["id"],m.get("ecosystem"),m.get("name"),m.get("version"))
            item=grouped.get(key)
            if item is None:
                if m.get("fixed_versions"):
                    action="Upgrade to a source-listed fixed version on the matching release branch: "+", ".join(m["fixed_versions"][:8])+". Verify compatibility and the selected branch before rollout."
                else: action="No fixed version was identified in the retrieved OSV record; review the linked advisory and vendor guidance."
                item={"vulnerability_id":v["id"],"package":m["name"],"installed_version":m["version"],"action":action,"evidence_id":v["evidence_id"],"evidence_url":v["evidence_url"],"status":"RECOMMENDATION_REQUIRES_REVIEW","source_files":[]}
                grouped[key]=item
            source=m.get("source_file")
            if source and source not in item["source_files"]: item["source_files"].append(source)
    return list(grouped.values())

def _dependency_key(d):
    return (d.get("source_file"),d.get("ecosystem"),d.get("name"),d.get("version"))

def _vulnerability_key(v):
    return tuple(sorted(v.get("cve_ids") or [v.get("id")]))

def _vulnerability_fingerprint(v):
    matches=sorted((m.get("name"),m.get("ecosystem"),m.get("version"),m.get("source_file")) for m in v.get("matches",[]))
    nvd=sorted((r.get("id"),r.get("last_modified"),r.get("cvss")) for r in v.get("nvd_records",[]))
    return digest([v.get("id"),v.get("modified"),v.get("summary"),v.get("severity_label"),matches,nvd])

def _compare_scans(previous, current):
    current_deps={_dependency_key(d):d for d in current.get("dependencies",[])}
    current_vulns={_vulnerability_key(v):v for v in current.get("vulnerabilities",[])}
    if not previous:
        return {"changed":True,"initial_snapshot":True,"previous_snapshot_id":None,"snapshot_id":current["scan_id"],"repository_commit_changed":True,"dependencies_added":len(current_deps),"dependencies_removed":0,"advisories_added":len(current_vulns),"advisories_removed":0,"advisories_modified":0,"nvd_records_checked":current.get("nvd_status",{}).get("queried",0),"nvd_records_matched":len(current.get("nvd_records",[]))}
    old_deps={_dependency_key(d):d for d in previous.get("dependencies",[])}
    old_vulns={_vulnerability_key(v):v for v in previous.get("vulnerabilities",[])}
    modified=sum(1 for key,v in current_vulns.items() if key in old_vulns and _vulnerability_fingerprint(v)!=_vulnerability_fingerprint(old_vulns[key]))
    old_nvd={r.get("id"):digest(r) for r in previous.get("nvd_records",[]) if r.get("id")}
    new_nvd={r.get("id"):digest(r) for r in current.get("nvd_records",[]) if r.get("id")}
    return {"changed":current["scan_id"]!=previous.get("scan_id"),"initial_snapshot":False,"previous_snapshot_id":previous.get("scan_id"),"snapshot_id":current["scan_id"],"repository_commit_changed":current.get("repository",{}).get("commit_sha")!=previous.get("repository",{}).get("commit_sha"),"dependencies_added":len(current_deps.keys()-old_deps.keys()),"dependencies_removed":len(old_deps.keys()-current_deps.keys()),"advisories_added":len(current_vulns.keys()-old_vulns.keys()),"advisories_removed":len(old_vulns.keys()-current_vulns.keys()),"advisories_modified":modified,"nvd_records_checked":current.get("nvd_status",{}).get("queried",0),"nvd_records_matched":len(current.get("nvd_records",[])),"nvd_records_modified":sum(1 for key,value in new_nvd.items() if key in old_nvd and old_nvd[key]!=value)}

def ingest_repository(repo_url,branch=None,path_prefix=None,previous_scan=None):
    if offline_mode(): raise IngestError("Live GitHub/OSV scanning is disabled by AION_OFFLINE_MODE.")
    base=fetch_repo_manifests(repo_url,branch,path_prefix)
    deps=base["dependencies"]
    vulnerabilities=query_vulnerabilities(deps) if deps else []
    for v in vulnerabilities:
        v["matches"]=[m for m in v.get("matches",[]) if any(_dependency_key(m)==_dependency_key(d) for d in deps)]
    vulnerabilities=[v for v in vulnerabilities if v["matches"] and not v.get("withdrawn")]
    cve_ids=sorted({cve for v in vulnerabilities for cve in v.get("cve_ids",[])})
    nvd_status=query_nvd_cves(cve_ids)
    # An NVD outage is not evidence that previously observed CVE records vanished.
    # Retain the last successful enrichment in this process and label it stale.
    if nvd_status.get("status")=="UNAVAILABLE" and previous_scan:
        prior_records=[r for r in previous_scan.get("nvd_records",[]) if r.get("id") in set(cve_ids)]
        if prior_records:
            nvd_status={**nvd_status,"records":prior_records,"stale":True,"note":(nvd_status.get("note","")+" Last successful NVD records are retained and marked stale.").strip()}
    nvd_by_id={record.get("id"):record for record in nvd_status.get("records",[]) if record.get("id")}
    for v in vulnerabilities:
        v["nvd_records"]=[nvd_by_id[cve] for cve in v.get("cve_ids",[]) if cve in nvd_by_id]
    scan_id="SCAN-"+digest([base["repository"]["id"],base["repository"]["branch"],base["repository"].get("commit_sha"),deps,vulnerabilities,nvd_status.get("records",[])])[:16]
    for d in deps: d["dependency_id"]="DEP-"+digest([scan_id,d["ecosystem"],d["name"],d.get("version"),d["source_file"]])[:16]
    dep_map={_dependency_key(d):d["dependency_id"] for d in deps}
    for v in vulnerabilities:
        for m in v["matches"]: m["dependency_id"]=dep_map.get(_dependency_key(m))
        v["matches"]=[m for m in v["matches"] if m.get("dependency_id")]
    now=datetime.now(timezone.utc).isoformat()
    source_fingerprints={"github":digest([base["repository"].get("commit_sha"),base["manifest_paths"],deps]),"osv":digest([{**{k:v.get(k) for k in ("id","cve_ids","modified","withdrawn","severity_label")},"matches":sorted(_dependency_key(m) for m in v.get("matches",[]))} for v in vulnerabilities]),"nvd":digest(nvd_status.get("records",[]))}
    scan={**base,"scan_id":scan_id,"vulnerabilities":vulnerabilities,"nvd_records":nvd_status.get("records",[]),"nvd_status":nvd_status,"source_status":{"github":"CURRENT","osv":"CURRENT" if deps else "NO_DEPENDENCIES","nvd":nvd_status.get("status","UNAVAILABLE")},"source_fingerprints":source_fingerprints,"hypotheses":[],"mitigations":_mitigations(vulnerabilities),"risk":score(vulnerabilities,[]),"created_at":now,"updated_at":now,"graph":None,"neo4j_status":"NOT_CONFIGURED"}
    scan["update_summary"]=_compare_scans(previous_scan,scan)
    scan["graph"]=_graph(scan)
    store,status=Neo4jGraphStore.connect_from_env()
    scan["neo4j_status"]=status
    if store:
        try: scan["graph"]=store.write_scan(scan); scan["neo4j_status"]="CONNECTED ? GRAPH WRITTEN"
        except Exception as e: scan["neo4j_status"]="WRITE_FAILED:"+type(e).__name__
        finally: store.close()
    if scan["graph"] is None: scan["graph"]=_graph(scan)
    runtime_state.SCAN=scan
    return public_scan(scan)

def refresh_repository():
    previous=runtime_state.SCAN
    if not previous: raise ValueError("Scan a repository before updating its knowledge graph.")
    repo=previous.get("repository") or {}
    if not repo.get("url"): raise ValueError("The current scan has no repository URL to refresh.")
    return ingest_repository(repo["url"],repo.get("branch"),previous.get("path_prefix"),previous_scan=previous)

def public_scan(scan=None):
    s=scan or runtime_state.SCAN
    if not s:return {"status":"NO_SCAN"}
    return {k:s.get(k) for k in ("scan_id","repository","path_prefix","manifest_paths","files_scanned","scenario","dependencies","vulnerabilities","nvd_records","nvd_status","source_status","source_fingerprints","update_summary","created_at","updated_at","hypotheses","mitigations","risk","neo4j_status","graph","source","code_executed")}

def analyze_repository(proposer):
    scan=runtime_state.SCAN
    if not scan: raise ValueError("Ingest a repository before requesting Gemini analysis.")
    vulns=scan["vulnerabilities"]
    if len(vulns)<2:
        return {"status":"NOT_ENOUGH_FINDINGS","message":"At least two affected vulnerability records are needed for a pairwise chain proposal.","risk":scan["risk"],"hypotheses":[]}
    entity_map={}
    for v in vulns:
        entity_map[v["id"]]=v["id"]
        for cve in v.get("cve_ids",[]): entity_map[cve]=v["id"]
    ids=sorted(entity_map)
    evidence=sorted({evidence_id for v in vulns for evidence_id in [v["evidence_id"], *[r.get("evidence_id") for r in v.get("nvd_records",[]) if r.get("evidence_id")]]})
    passages=[{"id":v["id"],"cve_ids":v["cve_ids"],"severity":{"value":v.get("severity_label","UNKNOWN"),"source":"OSV"},"summary":v["summary"],"details":v["details"][:1400],"evidence_id":v["evidence_id"],"references":v["references"][:5],"nvd_enrichment":[{"evidence_id":r.get("evidence_id"),"url":r.get("url"),"last_modified":r.get("last_modified"),"status":r.get("status"),"cvss":r.get("cvss"),"weaknesses":r.get("weaknesses",[]),"description":r.get("description","")[:1400]} for r in v.get("nvd_records",[])],"affected_occurrences":[{"package":m["name"],"version":m["version"],"manifest":m.get("source_file")} for m in v.get("matches",[])]} for v in vulns]
    scenario=scan.get("scenario") or {}
    context={"scenario_title":scenario.get("title"),"scenario_note":scenario.get("note"),"components":scenario.get("services",[]),"declared_paths":scenario.get("connections",[])}
    instruction="Consider whether two findings' documented preconditions and impacts plausibly combine within the declared demo topology. Return only MAY_ENABLE hypotheses; do not claim a verified exploit path. Cite only supplied evidence IDs. Keep source roles distinct: OSV supports package/version matching; NVD fields are CVE enrichment and do not independently prove the repository is affected. Add impact_level LOW, MODERATE, or HIGH as a scenario estimate, and explain the combined impact separately. Topology is demo-only and does not prove deployment reachability."
    response=proposer(json.dumps({"instruction":instruction,"demo_context":context,"records":passages},ensure_ascii=False),known_entities=ids,known_evidence=evidence)
    if response.get("mode")!="gemini_live": return {"status":response.get("mode","OFFLINE"),"proposal_response":response,"hypotheses":[],"risk":scan["risk"]}
    from phase2.quarantine_gate import validate
    from phase2.proposal_cache import cache_key
    known={v["id"] for v in vulns}; known_evidence=set(evidence); accepted=[]
    for candidate in response.get("candidates",[])[:30]:
        raw_subject=candidate.get("subject");raw_object=candidate.get("object")
        subject=entity_map.get(raw_subject);obj=entity_map.get(raw_object);predicate=candidate.get("predicate")
        normalized={**candidate,"subject":subject,"object":obj}
        gate=validate(normalized,known,known_evidence) if subject and obj else {"status":"REJECTED","errors":["Unknown vulnerability ID."],"trusted_graph_write":False}
        if predicate!="MAY_ENABLE": gate={"status":"REJECTED","errors":["Only MAY_ENABLE vulnerability-to-vulnerability hypotheses are permitted."],"trusted_graph_write":False}
        if subject==obj: gate={"status":"REJECTED","errors":["Self-links are not permitted."],"trusted_graph_write":False}
        labels={v["id"]:(v.get("cve_ids") or [v["id"]])[0] for v in vulns}
        impact=str(candidate.get("impact_level","MODERATE")).upper()
        if impact=="MEDIUM": impact="MODERATE"
        if impact not in {"LOW","MODERATE","HIGH"}: impact="MODERATE"
        h={"proposal_id":"PROP-"+cache_key(json.dumps(normalized,sort_keys=True),"aion-chain-proposal-v1",response.get("model","unknown"))[:14],"subject":subject,"subject_label":labels.get(subject,raw_subject),"predicate":predicate,"object":obj,"object_label":labels.get(obj,raw_object),"evidence_ids":candidate.get("evidence_ids",[]),"statement":candidate.get("statement",candidate.get("rationale","Candidate relationship proposed by Gemini.")),"impact_level":impact,"impact_summary":str(candidate.get("impact_summary") or "Gemini scenario estimate; requires independent review.")[:700],"gate_status":gate["status"],"gate":gate,"trusted_graph_write":False,"model":response.get("model")}
        accepted.append(h)
    scan["hypotheses"]=accepted
    for h in accepted:
        if h["gate_status"]!="REJECTED":
            scan["mitigations"].append({"vulnerability_id":h["subject"],"package":"multi-vulnerability scenario","installed_version":"candidate chain","action":"Scenario-only mitigation: patch either participating component or add a verified control that interrupts the documented transition. Validate the candidate link and applicability before action.","evidence_id":", ".join(h.get("evidence_ids",[])),"status":"HYPOTHESIS_REQUIRES_REVIEW"})
    scan["risk"]=score(scan["vulnerabilities"],accepted)
    store,status=Neo4jGraphStore.connect_from_env()
    if store:
        try: scan["graph"]=store.write_hypotheses(scan,accepted);scan["neo4j_status"]="CONNECTED · HYPOTHESES STORED QUARANTINED"
        except Exception as e: scan["neo4j_status"]="HYPOTHESIS_WRITE_FAILED:"+type(e).__name__
        finally: store.close()
    else: scan["graph"]=_graph(scan)
    return {"status":"COMPLETE","model":response.get("model"),"hypotheses":accepted,"risk":scan["risk"],"mitigations":scan["mitigations"],"neo4j_status":scan["neo4j_status"],"graph":scan["graph"]}
