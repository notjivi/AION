# GitHub → dependencies → Neo4j → Gemini workflow

## Ingestion boundary

The dashboard accepts a GitHub repository URL and optional branch. AION reads the GitHub repository metadata/tree, then fetches only `requirements*.txt`, `pyproject.toml`, `package.json`, and `package-lock.json` manifests. It does not clone the repository, execute source, or upload repository source files. Public repositories work without a token; private repositories require a fine-grained, read-only `GITHUB_TOKEN` with Contents: read permission. [GitHub Trees API](https://docs.github.com/en/rest/git/trees)

Exact pinned versions are queried against OSV's batch API; ranges without a resolved version remain inventory-only. OSV records return IDs and modification metadata from batch queries, then AION fetches the details and source references. CVE IDs from those package-matched OSV records are separately enriched from NVD. NVD metadata does not establish package/version applicability. [OSV querybatch](https://google.github.io/osv.dev/post-v1-querybatch/) · [NVD Vulnerability API](https://nvd.nist.gov/developers/vulnerabilities)

## Graph projection

When Neo4j connection settings and the Python driver are configured, AION creates constraints and idempotently writes repository, component folder, manifest, dependency occurrence, package, vulnerability, evidence, and graph snapshot nodes. Relationships are tagged with the scan ID where they represent scan-specific facts. The dashboard graph comes back from Neo4j after a successful write. Without Neo4j, it uses an explicitly labeled in-memory projection and does not claim persistence. The button-driven refresh and its limitations are described in `GRAPH_UPDATE_AND_DETERMINISM.md`.

## Gemini hypotheses

The user triggers analysis after ingestion. AION sends Gemini vulnerability summaries/details, canonical finding IDs, affected package/version/manifest context, OSV source IDs, and returned NVD enrichment with separate evidence IDs, but not repository source code. Gemini may return `MAY_ENABLE` CVE-to-CVE hypotheses. Canonical-ID and evidence-presence gates run. Passing candidates remain `QUARANTINED`/`REVIEW_REQUIRED`; they are stored as `MAY_ENABLE` relationships in Neo4j and shown as dashed proposal edges. They do not become validated facts or change the trusted baseline score. The quarantine gate does not yet prove that a declared `CAN_REACH` route connects the components implicated by the two findings, so a review-required candidate is not a reachability-validated path.

## Risk and mitigation display

The dashboard compares a baseline AION relative exposure index with a proposed-chain scenario preview. Formula: 10 points per unique affected dependency-to-vulnerability match, plus 20 per non-rejected Gemini hypothesis, capped at 100. This is uncalibrated, is not CVSS, and is a preview only. The baseline remains unchanged until a relationship is independently validated. For each affected dependency, AION surfaces fixed versions reported by OSV where available; humans must verify branch compatibility and patch guidance.

## Configuration and run

Install `requirements.txt`, copy `.env.example` to `.env`, set a new Neo4j password, and configure Neo4j credentials, optional read-only GitHub token, and Gemini key. Start Neo4j, then run `python -m aion.api` and open `http://127.0.0.1:8000/`. Credentials stay in the local ignored `.env`; never place them in the dashboard or ZIP.

The GitHub/OSV flow requires network access. The Neo4j write path requires a reachable database. The Gemini analysis button requires a configured API key. No repository scan should be described as complete when a manifest could not be fetched or an ecosystem version was unresolved.
