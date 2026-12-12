def normalize_vulnerability(raw,source_id):
    return {"id":raw["id"],"source_ids":[source_id],"status":"UNVALIDATED","recorded_from":raw.get("published")}
