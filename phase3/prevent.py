def guardrail(assessment):
    risk = "POTENTIAL" in assessment["verdict"]
    return {"status":"GENERATED" if risk else "NOT_REQUIRED","action":"Validate patch applicability and review exposure" if risk else None,"human_approval_required":True,"assessment_id":assessment["assessment_id"]}
