# AION / VERITAS

**Ontology-governed, evidence-led software supply-chain security assurance.**

AION connects repository dependencies, vulnerability advisories, supporting evidence, and component paths in a knowledge graph. Deterministic rules structure and validate the evidence context; Gemini explores possible relationships among known findings; VERITAS shows how those relationships can change risk and mitigation priorities.

## Domain

Software supply-chain security is relational: a package occurs in a manifest at a particular version, that version may match an advisory, and the package belongs to a component within a repository. Documented paths between components add the context needed to reason about downstream impact. A knowledge graph makes these entities and relationships available as structured context for an agent.

## Architecture

```mermaid
flowchart LR
    GH[GitHub repository] --> M[Manifest and topology ingestion]
    M --> O[OSV exact-version matching]
    O --> N[NVD CVE enrichment]
    O --> G[Ontology-shaped knowledge graph]
    N --> G
    G --> DB[(Neo4j)]
    G --> C[Evidence-grounded context]
    C --> AI[Gemini relationship analysis]
    AI --> V[Ontology and evidence validation]
    V --> H[Reviewable candidate paths]
    H --> R[Risk impact and mitigation]
```

The graph organizes:

- Repository ? component folder ? manifest ? dependency occurrence ? package.
- Exact package/version occurrence ? advisory ? source evidence.
- Component-to-component reachability paths and their relationship labels.
- Vulnerability-to-vulnerability `MAY_ENABLE` proposals with evidence and review state.

The ontology provides the vocabulary for repositories, components, manifests, packages, vulnerabilities, evidence, paths, claims, controls, and decisions. Query-specific context is assembled from those graph relationships and source identifiers.

## Evidence and update flow

A repository scan reads supported dependency manifests and topology metadata. Exact dependency versions are checked against OSV; matching CVE records are enriched with NVD information. A user-triggered graph update rereads the selected branch, compares source state, and presents changes with source status and a snapshot identifier. Neo4j stores the graph when configured.

A `CAN_REACH` edge carries its label and source metadata. It represents a modeled component path and is included as context for analysis. `AFFECTED_BY` is grounded in the exact package/version advisory match, while `SUPPORTED_BY` connects the claim to evidence.

## Gemini and VERITAS

Gemini receives a bounded context containing known findings, affected dependency occurrences, component paths, and evidence identifiers. It proposes candidate relationships; validation checks entity identity, allowed relationship type, and supporting evidence. Proposals remain reviewable paths with explicit labels and do not silently replace established graph facts.

VERITAS presents the baseline exposure index and the post-proposal scenario preview together. Each accepted path carries a reason for its impact and a concise mitigation direction, so reviewers can see what changed and why. The score is a prioritization aid that follows the displayed rule weights.

## Context comparison

The dashboard includes a paired question view that sends the same question to Gemini twice: once with advisory records and once with those records plus the current graph projection. The answers are generated from the selected scan, so the comparison reflects its actual package matches, evidence, and modeled relationships. The [ontology map](http://127.0.0.1:8000/ontology.html) shows the graph vocabulary and how source-backed, declared, and proposed relationships differ.

## Data sources

- [GitHub Git Trees API](https://docs.github.com/en/rest/git/trees) for repository manifests and topology metadata.
- [OSV querybatch API](https://google.github.io/osv.dev/post-v1-querybatch/) for package/version advisory matching.
- [NVD Vulnerability API](https://nvd.nist.gov/developers/vulnerabilities) for CVE enrichment.
- [Gemini API](https://ai.google.dev/gemini-api/docs) for candidate relationship analysis.

Repository source code is not executed during manifest ingestion. Credentials belong in a local ignored `.env`; never commit API keys.

## Run the project source

From the AION / VERITAS project directory:

```powershell
python -m pip install -r requirements.txt
Copy-Item .env.example .env
# Set NEO4J_PASSWORD and any GitHub, NVD, or Gemini credentials used by your setup in .env.
docker compose up -d neo4j
python -m aion.api
```

Open `http://127.0.0.1:8000/` for the dashboard or `http://127.0.0.1:8000/ontology.html` for the ontology map, then enter a repository URL and scan. The **Update knowledge graph** action refreshes the selected repository and its advisory sources. The **Analyze repository findings** action requests Gemini candidate paths for review.

## Project materials

The project includes the dashboard, API, ontology vocabulary and shapes, Neo4j schema/query definitions, GitHub/OSV/NVD ingestion, Gemini proposal workflow, deterministic risk reasoning, and the demo/evaluation materials.
