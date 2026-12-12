# AION / VERITAS

**Ontology-governed, evidence-led software supply-chain security assurance.**

AION models repository dependencies, vulnerability advisories, evidence, and declared component paths as a knowledge graph. Deterministic rules handle source normalization, package/version matching, provenance checks, and baseline scoring. Gemini can suggest possible relationships between known findings, but those suggestions remain quarantined for review.

> **Repository note:** This README is being published as the first file in `notjivi/AION`. The GitHub repository will contain this overview only; the runnable prototype source tree and evaluation artifacts remain in the original project folder and are not part of that upload.

## Domain and problem

The prototype focuses on software supply-chain security. A package advisory is useful only when it is connected to its context: which repository and manifest declared the package, which version is present, which source supports the advisory match, and what component paths are documented. The graph makes those relationships explicit so an agent can receive bounded, traceable context rather than relying only on free-form model memory.

## Architecture

```mermaid
flowchart LR
    GH[GitHub repository] --> M[Manifest and topology ingestion]
    M --> O[OSV exact-version advisory matching]
    O --> N[NVD CVE enrichment]
    O --> G[Ontology-shaped graph]
    N --> G
    G --> DB[(Neo4j, optional)]
    G --> C[Bounded evidence context]
    C --> L[Gemini candidate proposals]
    L --> Q[Canonical ID and evidence gates]
    Q --> H[Quarantined MAY_ENABLE hypotheses]
    H --> R[Scenario risk preview and human review]
```

The prototype graph includes:

- Repository ? component folder ? manifest ? dependency occurrence ? normalized package.
- Exact package/version occurrence ? advisory match ? source evidence.
- Explicit component reachability from `infra_topology.json` or `aion_scenario.json`.
- Gemini-proposed CVE-to-CVE `MAY_ENABLE` links, kept separate from trusted facts.

`CAN_REACH` means the topology file declares a path. It is not network telemetry and does not prove a production route. A dependency manifest alone never creates a component-to-component flow.

## Update lifecycle

The **Update knowledge graph** action re-reads the selected GitHub branch and manifests, checks exact dependency versions against OSV, and enriches CVE IDs returned by OSV with NVD records. It reports repository/source status and the changes observed since the previous scan. Neo4j persistence is optional; the dashboard labels its in-memory projection when Neo4j is unavailable.

NVD data enriches a CVE record; it does not establish that a particular package version is affected. The prototype refresh is user-triggered. It is not an unattended webhook service or a durable event/archive system. The previous-scan comparison currently lives in process memory.

## Determinism and model boundary

For fixed source responses and configuration, manifest normalization, exact-match filtering, ontology gates, graph projection, and the displayed baseline formula are deterministic. Gemini wording and proposed relationships remain probabilistic. The model may only propose links among known findings and supplied evidence identifiers; it cannot write trusted graph facts automatically.

The relative exposure index is an uncalibrated prioritization aid, not CVSS, probability, exploitability, or a final security decision. The baseline weights unique affected CVE/package/version pairs by advisory severity. A separate scenario preview can add points for non-rejected Gemini hypotheses; it does not rewrite the baseline.

## Data sources

- [GitHub Git Trees API](https://docs.github.com/en/rest/git/trees) and repository file contents for manifests and explicit topology metadata.
- [OSV querybatch API](https://google.github.io/osv.dev/post-v1-querybatch/) for exact package/version advisory matching.
- [NVD Vulnerability API](https://nvd.nist.gov/developers/vulnerabilities) for CVE enrichment.
- [Gemini API](https://ai.google.dev/gemini-api/docs) for untrusted candidate generation when configured.

The scanner reads supported manifests and topology metadata. It does not clone or execute repository source code. Private repository access requires a read-only GitHub token.

## Run the full prototype

The following commands apply to the **original project source folder**. They cannot run from the README-only GitHub repository until the source tree is published there.

Requirements: Python 3.10+, Docker, network access for live GitHub/OSV/NVD calls, and optional credentials for private GitHub repositories or Gemini.

```powershell
python -m pip install -r requirements.txt
Copy-Item .env.example .env
# Set a local Neo4j password; add optional Gemini, NVD, and GitHub credentials.
docker compose up -d neo4j
python -m eval.run_eval
python -m aion.api
```

Open `http://127.0.0.1:8000/`, enter a GitHub repository URL, and scan. Configure credentials only in the ignored local `.env`; never commit keys or place them in the dashboard.

## Evaluation and limits

The included five-case deterministic evaluation checks authored rule outcomes. Its 5/5 result is not a live LLM benchmark, hallucination rate, or proof that graph retrieval outperforms a no-graph baseline.

Not yet demonstrated: a controlled with/without-knowledge-graph model comparison; independent semantic/citation review; topology reachability as a hard gate for Gemini proposals; Neo4j query-plan and latency measurements; unattended updates; durable historical source events; executable SHACL validation; and vector embedding/cosine retrieval. No claim of zero hallucinations or measured query speed is made.

## Security

- Keep `.env` out of version control and rotate any key that has been exposed.
- Use a read-only GitHub token when private repository access is required.
- Review all candidate relationships and remediation suggestions before acting.
- Treat topology declarations and model proposals as input evidence with explicit provenance, not as verified production facts.
