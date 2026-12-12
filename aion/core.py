import hashlib, json

RULE_VERSION = "1.0.0"
ONTOLOGY_VERSION = "1.0.0"
SOURCES = {
 "CERT-EU-2024-004": ("https://cert.europa.eu/publications/security-advisories/2024-004/", "CERT-EU", ["IVANTI_CHAIN"]),
 "NVD-CVE-2023-46805": ("https://nvd.nist.gov/vuln/detail/CVE-2023-46805", "NVD", ["CVE-2023-46805"]),
 "NVD-CVE-2024-21887": ("https://nvd.nist.gov/vuln/detail/CVE-2024-21887", "NVD", ["CVE-2024-21887"]),
 "NCSC-IVANTI": ("https://www.ncsc.gov.uk/news/exploitation-ivanti-vulnerabilities", "UK-NCSC", ["IVANTI_CHAIN"]),
 "SYNTHETIC-RULESET-1": (None, "AION_FIXTURE", ["SIM_CHAIN"]),
}

def digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":" )).encode()).hexdigest()

def _result(kind, verdict, reason, entities, evidence, limitations):
    ev=[]
    for eid in evidence:
        if eid in SOURCES:
            url,family,supports=SOURCES[eid]
            ev.append({"evidence_id":eid,"url":url,"source_family":family,"supports":supports,"status":"CURRENT_IN_FIXTURE"})
    obj={"assessment_id":"ASSESS-"+digest([kind,verdict,entities,evidence])[:12],"case_type":kind,"verdict":verdict,"reason":reason,"confidence_category":"HIGH_EVIDENCE" if len({x['source_family'] for x in ev})>=2 else "INSUFFICIENT_EVIDENCE" if not ev else "MODERATE_EVIDENCE","entities":entities,"evidence":ev,"claims":[{"claim_id":"CLM-001","statement":reason,"evidence_ids":[x['evidence_id'] for x in ev],"validation_status":"SUPPORTED_BY_FIXTURE" if ev else "UNSUPPORTED"}],"limitations":limitations,"ontology_version":ONTOLOGY_VERSION,"rule_set_version":RULE_VERSION,"snapshot_id":"SNAP-AION-OFFLINE-001"}
    obj["input_hash"]=digest(obj)
    return obj

def ivanti_case(a_present=True,b_present=True,b_patched=False,evidence_complete=True):
    if b_patched: b_present=False
    if not a_present or not b_present:
        verdict="NO_COMPLETE_CHAIN"; reason="A required chain condition is absent or patched. This breaks this modeled chain only; it does not establish product security."
    elif not evidence_complete:
        verdict="INSUFFICIENT_EVIDENCE"; reason="Evidence for the prerequisite transition is missing; abstain from the compound conclusion."
    else:
        verdict="POTENTIAL_ATTACK_PATH_REVIEW_REQUIRED"; reason="The documented authentication bypass may satisfy the authenticated command-injection prerequisite under advisory conditions; this does not prove a particular deployment or exploitation."
    ids=["CVE-2023-46805","CVE-2024-21887"]
    ev=["CERT-EU-2024-004","NVD-CVE-2023-46805","NVD-CVE-2024-21887","NCSC-IVANTI"] if evidence_complete else ["NVD-CVE-2023-46805"]
    return _result("REAL_WORLD_INDEPENDENT_CASE",verdict,reason,ids,ev,["Both CVEs were disclosed together in January 2024; chain ordering is prerequisite logic.","Ivanti case is not connected to the synthetic payment repository."])

def synthetic_case(a_present=True,b_present=True,control_active=False,evidence_complete=True,compatible=True):
    if not evidence_complete: v="INSUFFICIENT_EVIDENCE"; r="A synthetic transition lacks fixture evidence; chain not admitted."
    elif not a_present or not b_present: v="NO_COMPLETE_CHAIN"; r="Both simulated conditions are required; absence or patching breaks this chain."
    elif not compatible: v="NO_COMPLETE_CHAIN"; r="Modeled prerequisites are incompatible for this synthetic target."
    elif control_active: v="BLOCKED_BY_ACTIVE_CONTROL"; r="The synthetic active control interrupts this modeled chain."
    else: v="POTENTIAL_HIGH_IMPACT_CHAIN_REVIEW_REQUIRED"; r="SIM-VULN-001 exposes a prerequisite consumed by SIM-VULN-002; the explicit synthetic rules produce a high-impact modeled outcome. Severity scores are not added."
    return _result("SIMULATED",v,r,["SIM-VULN-001","SIM-VULN-002"],["SYNTHETIC-RULESET-1"],["All vulnerabilities, topology, controls, and impacts are simulated."])

def context_package(question="Assess Ivanti chain"):
    return {"task":{"intent":"ASSESS_COMPOUND_EXPOSURE","target_id":"ivanti-independent-case","time_scope":"FROZEN_FIXTURE","required_evidence":True,"abstention_allowed":True},"ontology_version":ONTOLOGY_VERSION,"rule_set_version":RULE_VERSION,"graph_snapshot_id":"SNAP-AION-OFFLINE-001","entities":[{"id":"CVE-2023-46805","type":"Vulnerability"},{"id":"CVE-2024-21887","type":"Vulnerability"}],"relationships":[{"type":"SATISFIES_PREREQUISITE","from":"CVE-2023-46805","to":"CVE-2024-21887","evidence_ids":["CERT-EU-2024-004","NCSC-IVANTI"],"scope":"documented conditions; no deployment asserted"}],"relevant_rules":["R-CHAIN-001 require conditions and compatible prerequisite","R-EVIDENCE-001 abstain when required evidence is missing","R-TEMPORAL-001 patch breaks only this chain"],"evidence":[{"id":k,"url":v[0],"source_family":v[1]} for k,v in SOURCES.items() if k!="SYNTHETIC-RULESET-1"],"temporal_state":{"mode":"offline_fixture","as_of":"2026-12-12","live_refresh":False},"contradictions":[],"missing_information":["No deployment inventory links Ivanti to an environment."],"allowed_tools":["evaluate_ivanti","evaluate_synthetic","simulate_patch","retrieve_claim_evidence"],"output_contract":{"must_cite_claims":True,"abstention_allowed":True},"question":question}

def resolve_context(question):
    if not any(k in question.lower() for k in ("ivanti","cve-2023-46805","cve-2024-21887","sim-vuln")):
        return {"status":"NEEDS_SCOPE","clarifying_question":"Which repository, product, or asset should I assess? The offline fixture has no real deployment inventory."}
    return {"status":"RESOLVED","context":context_package(question)}

def simulate_patch(chain="ivanti",vuln="CVE-2024-21887"):
    if chain=="synthetic": return synthetic_case(a_present=vuln!="SIM-VULN-001",b_present=vuln!="SIM-VULN-002")
    return ivanti_case(a_present=vuln!="CVE-2023-46805",b_present=vuln!="CVE-2024-21887")
