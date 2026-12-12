def project(assessment):
    return {"nodes":assessment.get("entities",[]),"edges":[],"database_write_enabled":False}
