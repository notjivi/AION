"""Fetch NVD CVE enrichment for CVEs present in the current OSV scan."""
import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_CVE_IDS = 100  # NVD cveIds accepts at most 100 CVE IDs per request.
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]+$", re.I)


def _cvss(metrics):
    for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_name) or []
        if not entries:
            continue
        entry = next((item for item in entries if item.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData") or {}
        score = data.get("baseScore")
        if score is None:
            continue
        return {
            "version": data.get("version"),
            "score": score,
            "severity": data.get("baseSeverity") or entry.get("baseSeverity"),
            "vector": data.get("vectorString"),
        }
    return None


def _normalize(item):
    cve = item.get("cve") or {}
    descriptions = cve.get("descriptions") or []
    description = next((d.get("value") for d in descriptions if d.get("lang") == "en"), "")
    weaknesses = sorted({
        d.get("value")
        for weakness in (cve.get("weaknesses") or [])
        for d in (weakness.get("description") or [])
        if d.get("value", "").startswith("CWE-")
    })
    references = sorted({
        ref.get("url")
        for ref in (cve.get("references") or [])
        if ref.get("url")
    })[:12]
    return {
        "id": cve.get("id"),
        "evidence_id": "NVD:" + str(cve.get("id")),
        "url": "https://nvd.nist.gov/vuln/detail/" + str(cve.get("id")),
        "description": str(description)[:4000],
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
        "cvss": _cvss(cve.get("metrics") or {}),
        "weaknesses": weaknesses[:20],
        "references": references,
    }


def query_nvd_cves(cve_ids):
    """Return NVD enrichment and a status without making NVD a scan dependency."""
    ids = sorted({str(value).upper() for value in cve_ids if CVE_RE.fullmatch(str(value).upper())})
    if not ids:
        return {"status": "NOT_NEEDED", "checked_at": datetime.now(timezone.utc).isoformat(), "queried": 0, "records": [], "note": "No CVE identifiers were matched by OSV."}

    query_ids = ids[:MAX_CVE_IDS]
    headers = {"User-Agent": "AION-Veritas/0.3", "Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    url = NVD_CVE_API + "?" + urlencode({"cveIds": ",".join(query_ids)})
    request = Request(url, headers=headers)
    checked_at = datetime.now(timezone.utc).isoformat()
    try:
        with urlopen(request, timeout=35) as response:
            payload = json.loads(response.read())
    except HTTPError as exc:
        if exc.code == 429:
            note = "NVD rate-limited this refresh. Retry after the database's rate window resets."
        else:
            note = "NVD returned HTTP " + str(exc.code) + "."
        return {"status": "UNAVAILABLE", "checked_at": checked_at, "queried": len(query_ids), "records": [], "note": note}
    except (URLError, TimeoutError, json.JSONDecodeError):
        return {"status": "UNAVAILABLE", "checked_at": checked_at, "queried": len(query_ids), "records": [], "note": "NVD could not be reached or returned invalid JSON."}

    records = [_normalize(item) for item in payload.get("vulnerabilities", [])]
    returned = {record["id"] for record in records if record.get("id")}
    omitted = sorted(set(query_ids) - returned)
    skipped = sorted(set(ids) - set(query_ids))
    status = "PARTIAL" if skipped else "CURRENT"
    note = "NVD did not return records for: " + ", ".join(omitted[:12]) if omitted else ""
    if skipped:
        note = (note + " " if note else "") + str(len(skipped)) + " CVE IDs exceeded the per-refresh cap."
    return {
        "status": status,
        "checked_at": checked_at,
        "queried": len(query_ids),
        "matched": len(returned),
        "omitted": omitted,
        "skipped": skipped,
        "records": records,
        "note": note,
    }
