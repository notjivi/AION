ALLOWED={"HAS_TRIGGER","HAS_IMPACT","SATISFIES_PREREQUISITE","REQUIRES_PREREQUISITE","MAY_ENABLE"}
def validate(p, known_entities, known_evidence):
    errors=[]
    if p.get("predicate") not in ALLOWED: errors.append("G1_STRUCTURE")
    if p.get("subject") not in known_entities or p.get("object") not in known_entities: errors.append("G2_CANONICAL_ENTITY")
    if not p.get("evidence_ids") or any(e not in known_evidence for e in p.get("evidence_ids",[])): errors.append("MNEMOSYNE_PROVENANCE")
    return {"status":"REJECTED" if errors else "REVIEW_REQUIRED","errors":errors or ["Independent semantic review required"],"trusted_graph_write":False}
