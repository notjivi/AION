def format_assessment(a):
    return {k:a[k] for k in ("verdict","reason","evidence","limitations")}
