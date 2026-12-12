def evaluate(options):
    eligible=[o for o in options if o.get("verified_fix") and o.get("downtime",0)<=o.get("max_downtime",0) and o.get("cost",0)<=o.get("max_cost",0)]
    return {"status":"FEASIBLE_OPTIONS" if eligible else "NO_FEASIBLE_OPTION","options":eligible}
