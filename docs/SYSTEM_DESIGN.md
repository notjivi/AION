# AION / VERITAS

## System Design Document

**Ontology-governed repository security assurance**  
Version 1.0 | 12 December 2026

## 1. Executive summary

AION / VERITAS turns repository manifests, exact package-version advisory matches, declared component paths, and source evidence into an ontology-shaped graph. Deterministic rules calculate a baseline exposure index; Gemini may propose relationships between known findings, but proposals remain quarantined for human review and affect only a scenario preview. Typed edges and provenance help reviewers distinguish a matched dependency from a declared path or an unverified chain hypothesis.

**Design goals**

- Preserve the source and meaning of each dependency, advisory, topology edge, and proposal.
- Separate deterministic facts and scoring from model-generated hypotheses.
- Show how a proposed relationship changes the scenario and what a reviewer can mitigate.

**Decision boundary.** The relative exposure index is a prioritization aid, not CVSS or a probability. A proposed CVE link is not a confirmed exploit chain.

---

## 2. Domain choice, use case, and ontology

### Why software supply-chain security

We chose repository-level software supply-chain security because its core facts are inherently connected. A repository contains component folders; components have manifests; manifests declare package occurrences at versions; those versions may match advisories; and components may have declared paths between them. Security questions often depend on the full sequence, not only the severity label on one advisory.

This makes the domain a strong fit for a knowledge graph. The graph can represent both what is directly observed and how facts relate, while retaining the evidence for each assertion. A flat spreadsheet can list CVEs and packages, but multi-hop questions such as “Could these vulnerabilities combine to affect audit integrity?” require repeated joins across package, component, topology, and advisory records. Named ontology relationships make those joins inspectable and reusable.

### Demonstration use case

The demo scans a selected GitHub repository and its component manifests. It creates a baseline from OSV-matched dependency findings, then lets a reviewer request Gemini analysis. Gemini receives bounded advisory, dependency, evidence, and topology summaries; it returns candidate vulnerability relationships. The reviewer can inspect labels, rationale, evidence IDs, and scenario impact before allowing a proposed path into the displayed graph.

The sample component folders and topology are demonstration data. A folder boundary does not prove that a service is deployed, and a declared `CAN_REACH` edge does not prove a live network route. The graph states what the source file declares and keeps that source visible.

### Ontology: the domain contract

The ontology defines what the system means by its objects and relationships. Core entities include `SoftwareRepository`, `Service`, `Manifest`, `DependencyOccurrence`, `Package`, `Vulnerability`, `Evidence`, `GraphSnapshot`, and reviewable proposal. The main relationships are:

| Relationship | Domain meaning | Primary basis |
| --- | --- | --- |
| `HAS_SERVICE` | Repository groups a component boundary | Repository tree or topology file |
| `HAS_MANIFEST` | Component has a dependency manifest | File path from the repository tree |
| `DECLARES_DEPENDENCY` | Manifest declares a package occurrence and version/range | Deterministic manifest parser |
| `USES_PACKAGE` | Occurrence resolves to normalized package identity | Ecosystem and package normalization |
| `AFFECTED_BY` | Exact occurrence matches an advisory | OSV query result filtered to occurrence |
| `SUPPORTED_BY` | A claim or finding is backed by source evidence | OSV/NVD record identifiers and URLs |
| `CAN_REACH` | Topology declares a component-to-component path | `infra_topology.json` or scenario data |
| `MAY_ENABLE` | Model or analyst proposes an interaction | Quarantined hypothesis, review required |

This vocabulary gives the agent a bounded context: it can distinguish an observed package match from a declared component path and from a proposed vulnerability interaction. That distinction improves traceability, supports consistent queries, and gives deterministic validators a schema to enforce. It also makes the graph updateable: a changed manifest, advisory, or topology source can be associated with affected nodes and edges rather than treated as an unrelated text blob.

---

## 3. Scope and technology choices

### Functional scope

- Accept a GitHub repository URL, optional branch, and optional manifest path prefix.
- Read supported manifests and topology metadata through GitHub APIs; do not clone or execute repository code.
- Resolve exact pinned package versions against OSV. Unresolved ranges remain inventory-only.
- Enrich CVEs returned by OSV with NVD records; NVD enrichment does not establish package applicability.
- Build an ontology-shaped projection, optionally persist it in Neo4j, and display nodes, source labels, and paths.
- Re-read repository and advisory data on the user-triggered graph update, compare scan snapshots, and report source status.
- Request Gemini candidate relationships, validate canonical IDs/evidence/predicate, quarantine passing candidates, and show scenario impact plus mitigation guidance.

### Technology selection

| Technology | Role | Why it fits this prototype |
| --- | --- | --- |
| Python 3.10+ | API, ingestion, parsers, graph adapter, deterministic rules | One language for source adapters and policy logic; standard-library HTTP server keeps the demo dependency-light |
| Neo4j 5 Community | Optional graph persistence and traversals | Property graph maps naturally to typed entities and multi-hop repository paths; local Compose keeps the demo reproducible |
| RDF / OWL / SHACL files | Formal ontology vocabulary and shape documentation | Gives domain concepts and intended constraints a portable semantic representation |
| Python validation gate | Runtime candidate validation | Simple, explicit checks run in the current API path; Python is the executable authority today |
| GitHub Trees API | Repository and manifest discovery | Reads selected files and metadata without cloning the repository |
| OSV Query API | Package-version advisory matching | Advisory service is designed for package/ecosystem/version queries |
| NVD API | CVE metadata enrichment | Adds CVSS and descriptive metadata after OSV has established package applicability |
| Gemini Developer API | Candidate relationship proposals | Adds semantic exploration while remaining outside the trusted fact and baseline-scoring path |
| HTML, CSS, JavaScript dashboard | Review and visualization | Runs with the local API and makes the evidence, graph, proposal, and score changes visible |

The Python runtime gate currently checks known entities, supplied evidence identifiers, and permitted proposal predicates. RDF/SHACL documents the semantic contract; SHACL is not currently invoked as an ingestion gate. This separation lets the demo remain understandable while preserving a path to a formal validator in a production design.

### Non-functional requirements

- **Explainability:** Every displayed finding and proposed path should expose its source and state.
- **Safe failure:** Missing or unavailable sources must be surfaced; the application should not report a successful refresh when required GitHub or OSV retrieval failed.
- **Bounded input:** Manifest, tree, and request size limits constrain ingestion work.
- **Secret handling:** API keys and private-repository tokens stay in environment configuration or ignored local `.env` files, never in dashboard code or repository commits.
- **Review control:** Model output must not silently become a trusted graph fact or final verdict.

---

## 4. End-to-end architecture

```mermaid
flowchart LR
  U[Reviewer] --> UI[Browser dashboard]
  UI --> API[Local Python API]
  API --> GH[GitHub Trees and contents]
  API --> OSV[OSV exact-version query]
  API --> NVD[NVD CVE enrichment]
  GH --> PARSE[Manifest and topology parsers]
  OSV --> MATCH[Occurrence-level applicability]
  NVD --> MATCH
  PARSE --> ONT[Ontology projection]
  MATCH --> ONT
  ONT --> NEO[(Neo4j, optional)]
  ONT --> CTX[Bounded evidence context]
  CTX --> GEM[Gemini proposal API]
  GEM --> GATE[Deterministic proposal gate]
  GATE --> REVIEW[Quarantined candidate paths]
  REVIEW --> SCORE[Scenario preview and mitigation]
  SCORE --> UI
```

### Request sequence

1. The reviewer submits a GitHub URL and optional branch or folder prefix.
2. The API validates the repository URL, fetches repository metadata/tree, then reads supported manifests and topology JSON.
3. Parsers preserve the source path for each dependency occurrence. A package identity is normalized separately from the occurrence so repeated package use in different component folders remains visible.
4. Exact package versions are sent to OSV. Results are filtered back to the matching occurrence. CVEs from those results are then enriched from NVD.
5. A scan ID and source fingerprints identify the snapshot. The graph projection joins repository, component, manifest, occurrence, package, vulnerability, evidence, and declared topology facts.
6. When configured, Neo4j receives the scan projection and dashboard queries return the persisted graph. Without a configured database, the current dashboard can use an explicitly labeled in-memory graph projection.
7. On request, Gemini receives the bounded security context, not repository source code. The deterministic gate rejects unknown entities, missing/unknown evidence, and unsupported predicates.
8. Passing candidates remain quarantined for review. VERITAS shows the baseline index, scenario preview, candidate label/reason, and package-fix guidance.

### Evidence and context boundary

OSV establishes the exact package/version advisory match used by `AFFECTED_BY`. NVD adds descriptive and scoring metadata for returned CVEs; it is not used as proof that a package version is affected. Gemini receives advisory details, known IDs, package/version/manifest context, and evidence IDs, but not the repository's source files. The model can suggest a relationship among known entities; the application controls validation, persistence state, and scoring.

---

## 5. Graph model, updates, and queries

### Graph projection

```mermaid
flowchart LR
  R[SoftwareRepository] -->|HAS_SERVICE| S[Service / component]
  S -->|HAS_MANIFEST| M[Manifest]
  M -->|DECLARES_DEPENDENCY| D[DependencyOccurrence]
  D -->|USES_PACKAGE| P[Package]
  D -->|AFFECTED_BY| V[Vulnerability]
  V -->|SUPPORTED_BY| E[Evidence: OSV / NVD]
  S -->|CAN_REACH, declared| S2[Related component]
  V -.->|MAY_ENABLE, quarantined| V2[Candidate vulnerability]
```

Occurrence identity includes the manifest path and package/version so that the same package in two components is not collapsed into one location. Advisory matching and evidence links are scan-scoped. `CAN_REACH` is read from repository topology data; dependency manifests do not create service paths. The model proposal edge is visually distinct and carries status, proposal ID, cited evidence IDs, impact label, and summary.

### Update behavior

The **Update knowledge graph** action re-reads the selected repository branch and supported source files, re-runs OSV matching, checks NVD for the CVEs discovered by those matches, fingerprints sources, constructs a new graph snapshot, and compares it with the last scan held by the API process. Neo4j stores the graph snapshot when configured. If the API restarts, the comparison baseline is lost and the next scan establishes a fresh baseline; the current project does not maintain a durable event log of every source payload. NVD outages can leave prior in-process records marked stale. GitHub or OSV failure prevents a successful refresh result.

### Query and index design

The graph schema defines unique identifiers for repository, service, manifest, dependency occurrence, package, vulnerability, evidence, and snapshot nodes. Lookup indexes cover CVE identifiers, package ecosystem/name, dependency ecosystem/name/version, service path, and repository/snapshot time. Query templates are parameterized and organized around repository findings, exact applicability, prerequisite chains, service paths, and supporting evidence. The model does not generate Cypher. Query plans and latency must be measured against the actual target data before making performance claims.

The repository includes broader ontology query families for planned IAM permissions, controls, decisions, invalidation, and temporal state. These represent the domain direction; only the repository/dependency/advisory/topology portions described above are in the current dashboard workflow.

---

## 6. Risk-amplifying decisions and review policy

### Why a relationship can change the decision

A risky decision can be one that joins two previously separate chains. For example, suppose one finding has a sourced effect and another has a sourced prerequisite. A proposed link from the first finding to the second can make the effect satisfy that prerequisite, creating a longer candidate path toward a sensitive component. The combined path may deserve more urgent review than either isolated advisory. This is a relationship-driven change in context, not a claim that each CVE's severity has changed.

The reviewer needs to see the new edge, its label, the evidence supporting the interaction, the component path it would traverse, the scenario score delta, and a practical mitigation. Useful labels include `HAS_TRIGGER`, `HAS_IMPACT`, `SATISFIES_PREREQUISITE`, `REQUIRES_PREREQUISITE`, and the proposal-level `MAY_ENABLE`. In the repository dashboard, Gemini candidates are presented as `MAY_ENABLE` proposals with impact labels and review state.

### Review sequence

1. **Check identity:** both vulnerability IDs must already exist in this scan.
2. **Check provenance:** each cited evidence ID must be present in the bounded source set.
3. **Check semantics:** the proposed predicate and direction must fit the ontology; the rationale must explain effect-to-prerequisite compatibility rather than merely restating two CVEs.
4. **Check system path:** verify that implicated components and any declared topology route make sense for the scenario. Today, topology is contextual input but is not a hard accept/reject gate in the Gemini proposal workflow.
5. **Review impact and action:** inspect the candidate's label, score delta, evidence, reachability caveat, and available fixed versions before deciding how to handle it.

Unknown IDs, invalid evidence, and unsupported proposal structures are rejected. Passing model proposals are `REVIEW_REQUIRED`/quarantined and are not trusted facts. In the current dashboard, non-rejected candidates appear as quarantined graph edges and contribute to the scenario preview; there is no approval action that promotes them into trusted facts. Any operational workflow should require an explicit reviewer decision and independent evidence before promotion.

### Relative exposure index

The implemented score is deliberately transparent and uncalibrated:

- Baseline: per unique affected CVE/package/version pair, LOW = 2, MEDIUM = 4, HIGH = 7, CRITICAL = 10 points; unknown severity defaults to 4. The sum is capped at 100.
- Scenario preview: add per distinct non-rejected candidate link: LOW = 4, MODERATE/MEDIUM = 8, HIGH = 12 points, then cap at 100.
- The baseline remains separate from Gemini's candidate-link contribution. The preview is a prioritization aid, not CVSS, likelihood, exploitability, or a final security decision.

The candidate contribution makes a potentially risk-amplifying relationship visible in the demo. Before using the value operationally, the weights would need calibration against reviewed incident and remediation data, and the topology path would need to become a hard gate for claims about affected services.

---

## 7. Deployment architecture and requirements

### Local demonstration deployment

```mermaid
flowchart TB
  B[Browser on demo laptop] -->|localhost:8000| API[Python API and static dashboard]
  API -->|Bolt localhost:7687| N[(Neo4j 5 Community container)]
  API -->|HTTPS outbound| GH[GitHub API]
  API -->|HTTPS outbound| OSV[OSV API]
  API -->|HTTPS outbound| NV[NVD API]
  API -->|HTTPS outbound, optional| GE[Gemini API]
  N --> VOL[(Docker named data volume)]
  ENV[Local .env secrets] -.-> API
  ENV -.-> N
```

The current Compose file starts Neo4j 5 Community with a named data volume and ports 7474/7687. The API is run from the project directory with `python -m aion.api` and binds to `127.0.0.1:8000`. The browser dashboard is served by that API. The UI can run without Neo4j using an in-memory projection, but that mode is not durable. External GitHub and OSV access is needed for live scans; NVD enriches returned CVEs; Gemini requires an API key and is optional for baseline scanning.

### Deployment requirement scope

**For the demo**

- Windows, macOS, or Linux developer workstation with Python 3.10+, Docker Engine/Desktop, and network access.
- A local `.env` containing a Neo4j password and only the optional API credentials required for the walkthrough.
- Outbound HTTPS to GitHub, OSV, NVD, and, when enabled, Gemini. No inbound public service is required for a laptop-only demo.
- A read-only GitHub token with Contents access only when reading a private repository or when higher authenticated API limits are needed.
- Persistent Docker volume for Neo4j data; the volume must survive a container restart.

**For a shared or production deployment**

- Place the API behind TLS termination and an authenticated reverse proxy; do not expose the current localhost-oriented API directly to the public internet.
- Store secrets in a managed secret store; restrict GitHub token scope and rotate all credentials.
- Use private network rules between API and database, durable backups, restore drills, health checks, logs, metrics, and alerting.
- Add user/tenant authorization, request throttling, audit logs, durable scan history, retention policy, and a hard topology gate before describing candidate paths as service impact.
- Define operational limits for repository size, manifests, external API retries, and model token budgets.

The current application is a single-process local prototype: scan comparison state is in process memory and is not a multi-user service. A hosted deployment requires the production controls above before it can serve organization-wide decisions.

### Deployment shape

For a first hosted pilot, run the Python API as a container or small VM service behind a reverse proxy and use a separately managed Neo4j instance or a secured self-hosted Neo4j deployment. Keep the model and advisory calls outbound from the API, with secrets injected at runtime. Scale the API horizontally only after moving scan state and job coordination out of process memory. Keep graph writes idempotent by repository and snapshot IDs; run backup/restore and query-plan checks as release gates.

---

## 8. Practicality, cost, relevance, and rollout

### Practicality and operating cost

The local demo is practical because the graph database is optional for in-memory walkthroughs and can be started with Compose for persistence. Ingestion is bounded to selected manifest types and exact version checks; it does not crawl all of NVD or execute repository code. This keeps the workflow understandable and makes the principal variable costs external API usage and the machine/network running the demo.

Neo4j Community Edition can be self-hosted for a prototype, with operational responsibility on the team. Neo4j currently lists AuraDB Free at $0 and a paid AuraDB Professional starting price; instance size, runtime, region, and current terms affect the bill. Gemini cost depends on the selected model, input/output token counts, tier, and any retry/fallback behavior. A simple estimate is:

`monthly model spend = scan analyses x average input tokens x current input rate + generated output tokens x current output rate`

Cache repeated advisory context where appropriate, bound prompt size, and monitor retries. Public API access does not remove rate limits or availability dependence. No cloud compute, storage, data transfer, tax, or support estimate is included here; production cost depends on chosen hosting and retention requirements. Check live pricing before procurement.

### What is distinctive and relevant

AION joins three useful ideas for modern DevSecOps: a domain ontology that gives the data a stable meaning; source provenance that lets a reviewer inspect why a graph edge exists; and a model-assisted proposal loop that explores interactions without granting the model authority over facts or final risk. The risk-amplification view focuses attention on the decision effect of connecting chains, while keeping the evidence, path label, and mitigation visible together.

This is relevant where teams already receive many isolated dependency alerts and need to understand which components and workflows deserve attention first. The design can grow from repository manifests into richer deployment topology, identity permissions, controls, change events, and decision history without changing the core principle: each relationship has a type, source, status, and review owner.

### Delivery sequence

1. **Demo baseline:** ingest a representative repository, render its ontology graph, and show the relative exposure index.
2. **Reviewed proposals:** inspect accepted and rejected candidate paths; verify each reason and mitigation against source evidence.
3. **Graph update demonstration:** change a manifest/advisory snapshot and show which graph facts changed and which remained stable.
4. **Evaluation:** run matched with-graph and without-graph questions using the same model, source cutoff, prompt budget, and review rubric; report decision accuracy, evidence support, abstention, latency, and token use.
5. **Pilot readiness:** add durable history, topology reachability gating, executable SHACL checks, authentication, monitoring, and recovery procedures.

### References and implementation sources

- Repository workflow and source boundaries: [`GITHUB_NEO4J_GEMINI_WORKFLOW.md`](GITHUB_NEO4J_GEMINI_WORKFLOW.md)
- Ontology and graph refresh behavior: [`GRAPH_UPDATE_AND_DETERMINISM.md`](GRAPH_UPDATE_AND_DETERMINISM.md)
- Domain and use case: [`DOMAIN_AND_USE_CASE.md`](DOMAIN_AND_USE_CASE.md)
- Database and queries: [`DATABASE_AND_QUERY_DESIGN.md`](DATABASE_AND_QUERY_DESIGN.md)
- [GitHub Git Trees API](https://docs.github.com/en/rest/git/trees) · [GitHub REST API rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)
- [OSV querybatch API](https://google.github.io/osv.dev/post-v1-querybatch/) · [NVD Vulnerability API](https://nvd.nist.gov/developers/vulnerabilities)
- [Gemini API pricing](https://ai.google.dev/gemini-api/docs/pricing) · [Neo4j pricing](https://neo4j.com/pricing/)

