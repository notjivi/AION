def plan(intent):
    return ["find_candidate_attack_chains","retrieve_claim_evidence"] if intent=="ASSESS_COMPOUND_EXPOSURE" else []
