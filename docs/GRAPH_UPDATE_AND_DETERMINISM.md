# Keeping the AION knowledge graph current

## Domain and scope

AION models software supply-chain security for a selected GitHub repository. The graph records what a repository declares, which exact package versions were resolved, which retrieved advisories match those versions, and which source records support each claim. It does not infer runtime reachability from a manifest.

## Ontology contract

| Relationship | Meaning | Evidence or rule |
| --- | --- | --- |
| `HAS_SERVICE` | Repository groups a component folder | Manifest path; a folder is only a component boundary, not proof of a deployed service |
| `HAS_MANIFEST` | Component contains a dependency manifest | File path returned by the repository tree/read |
| `DECLARES_DEPENDENCY` | Manifest pins or declares a package/version | Parser output; unresolved ranges remain inventory-only |
| `USES_PACKAGE` | Occurrence resolves to normalized ecosystem/package | Deterministic package normalization |
| `AFFECTED_BY` | Exact pinned occurrence matches an advisory | OSV query result, filtered back to the exact repository occurrence |
| `SUPPORTED_BY` | Finding links to a source record | Source ID, URL, and scan-scoped relationship |
| `CAN_REACH` | Declared topology has a path between components | `infra_topology.json` or `aion_scenario.json`; never inferred from dependency files |
| `MAY_ENABLE` | A model proposed a possible CVE interaction | Untrusted, quarantined candidate; human review required |

The Python ontology and validation rules are the executable authority for this prototype. The RDF vocabulary and SHACL shapes document the intended schema, but SHACL is not currently run as an ingestion gate. Unknown IDs, missing evidence, unsupported predicates, and self-links are rejected by the proposal gate. A passing Gemini proposal remains a hypothesis; it is never promoted into a trusted fact automatically.

## What the “Update knowledge graph” button does

1. Re-read the selected repository URL, branch, and optional manifest folder through GitHub's read API. No source is executed.
2. Parse supported manifests and compare the package/version occurrences with the previous in-memory scan.
   The root `infra_topology.json` is also read when a manifest folder is selected, so topology edges are not lost when scanning `vulnerable/`.
3. Query OSV for the current exact versions, then retain only matches tied to the repository's occurrences.
4. Take CVE IDs returned by those OSV findings and request their NVD records. NVD adds descriptions, status, weaknesses, CVSS, and modification dates; it does not establish package/version applicability.
5. Rebuild the graph and risk baseline from the retrieved facts, write scan-tagged relationships and a snapshot record to Neo4j when configured, then show added, removed, or modified counts and source status.

NVD is queried by CVE ID, not crawled wholesale. The API accepts up to 100 CVE IDs per request; larger sets are reported as partial. If NVD is temporarily unavailable, the current refresh reports that condition and retains the last successful NVD enrichment in memory when one exists, marked stale. A refresh starts with a GitHub read and OSV lookup; if either fails, the operation fails instead of claiming a successful update.

For `infra_topology.json`, component package names and exact versions are used to associate a declared topology service with a unique matching manifest where possible. A topology component remains visible when there is no unique manifest match; in that case the UI does not claim a folder-to-manifest mapping. `CAN_REACH` links preserve protocol, port, label, and topology source file, and render as dashed blue paths. An unconnected component remains unconnected by design.

Each scan has a content-derived ID based on repository revision, parsed dependencies, advisory data, and NVD enrichment. Neo4j stores source fingerprints and scan-scoped links so the dashboard reads the current scan's evidence relationships. The current prototype does not keep a durable event log or a complete immutable archive of every source payload. The previous-scan comparison also lives in process memory: after an API restart, scan the repository once to establish the comparison baseline again.

## Determinism, context, and hallucination control

The data path is deterministic for fixed source responses and configuration: parsers normalize manifests; OSV matching is constrained to exact occurrences; risk scoring deduplicates CVE/package/version pairs with a versioned, visible point formula; graph writes are keyed by scan and source IDs. Network services can change their responses, so the timestamp, commit, source status, and source fingerprints are part of the result.

Gemini is used only to propose possible relationships. Its bounded context contains known finding IDs, affected package/version/manifest occurrences, OSV descriptions and evidence IDs, and any returned NVD enrichment with its own evidence ID. The prompt distinguishes OSV's package-match role from NVD's CVE enrichment role. The model cannot add unknown entities or evidence, choose another predicate, write trusted graph facts, or change the baseline risk score. A non-rejected proposal adds only to an explicitly labeled, uncalibrated scenario preview and carries a review gate.

Current limitation: the deterministic gate checks known IDs, evidence presence, allowed predicate, and self-links, but does not yet validate that a `CAN_REACH` path connects the components implicated by a proposed CVE pair. Topology is contextual input and a graph edge, not yet a hard accept/reject condition for Gemini proposals.

“Deterministic” here describes the ontology rules, validation, score calculation, and graph projection, not the language model's generated wording. We do not claim zero hallucinations. The current five-row evaluation is a deterministic fixture check, not a live-model hallucination benchmark.

## How to measure whether the graph helps

Use a held-out set of reviewed questions with the same model, prompt template, source cutoff, token/context budget, and output schema in both arms:

| Arm | Context supplied |
| --- | --- |
| Without graph | Same raw source records and task instructions, retrieved without graph traversal |
| With graph | Same source records selected through ontology-constrained graph traversal, with provenance IDs |

Report decision accuracy, evidence precision and recall, unsupported-claim rate, abstention accuracy, schema/rule violations, median and p95 retrieval latency, and input tokens. Have reviewers label ground truth before running either arm. Publish the fixture, prompts, model/version, retrieval query, and per-question results. Report confidence intervals where sample size permits. A 5/5 fixture result alone is not evidence of live-model improvement.

## Hackathon explanation (about one minute)

“We chose software supply-chain security because a dependency finding only makes sense in context: which repository and manifest declared the package, which exact version is installed, which advisory matches that version, and what evidence supports each edge. Our ontology makes those relationships explicit. The Update Knowledge Graph action re-reads the selected GitHub manifests, checks exact versions against OSV, enriches returned CVEs from NVD, and records source status and a scan fingerprint so people can see what changed. Deterministic rules own ingestion, provenance checks, and baseline scoring. Gemini only suggests additional CVE relationships from a bounded, evidence-labelled context; those links stay quarantined and affect a clearly marked scenario preview until a person reviews them. We will compare the same questions with and without graph retrieval, controlling model and context budget, and measure accuracy, evidence support, hallucination/unsupported-claim rate, abstention, latency, and tokens. That lets us show where the graph adds useful context instead of claiming that an LLM is deterministic.”

## Team responsibility split

For a team presentation, assign distinct owners for domain/ontology and rule definitions; repository, OSV, and NVD ingestion; Neo4j schema, indexes, and query timing; model context and quarantine; and dashboard, benchmark, and demo narration. Each owner should explain their interface and evidence contract. The existing team-role document describes proposed responsibilities, not actual contributor history.

## External API reference

- [NVD Vulnerability API documentation](https://nvd.nist.gov/developers/vulnerabilities)
- [OSV querybatch API](https://google.github.io/osv.dev/post-v1-querybatch/)
- [GitHub Git Trees API](https://docs.github.com/en/rest/git/trees)
