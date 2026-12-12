# Hackathon readiness: what is covered

## The component links

The dashboard previously showed repository-to-folder and folder-to-manifest links, but no visible component-to-component links. The repository contains an `infra_topology.json`; ingestion was not reading it. The reader now imports its declared services and `can_reach_edges`, associates a service with a manifest only when its declared package and exact version identify a unique matching manifest, and carries the topology filename and protocol/port onto each edge. `CAN_REACH` is drawn as a dashed blue arrow. The fixture's three declared paths are gateway → auth (`HTTPS:443`), auth → internal admin (`HTTPS:8443`), and internal admin → config worker (`TCP:9000`). The isolated HR portal stays unconnected. These edges mean “declared in this topology fixture,” not “observed in production.”

The project also accepts `aion_scenario.json`. Manifest contents alone do not establish calls between components. To represent actual behavior, provide an architecture/topology file with evidence and provenance, or add a source-analysis phase that can justify the edge; do not invent labels such as “fetches audit results.”

## Kickoff checklist

| Kickoff requirement | Current state | Evidence / remaining work |
| --- | --- | --- |
| Choose and justify a domain | Covered | Software supply-chain security; dependency applicability and multi-step security context. See `DOMAIN_AND_USE_CASE.md`. |
| Define context, concepts, and relationships | Partial | Core repository, component, manifest, package, occurrence, vulnerability, evidence, topology, and proposal relations are modeled. IAM, controls, decisions, temporal invalidation, and operational asset context remain broader ontology concepts rather than complete live ingestion paths. |
| Identify data sources | Covered for prototype scope | GitHub manifests/topology, OSV exact-version matches, and NVD CVE enrichment are source-labelled. No source code is executed. |
| Ingestion and freshness after changes | Partial | User-triggered Update action rereads sources and reports diffs. It is not webhook/polling, durable event processing, or a durable last-known-good source archive. |
| Efficient graph storage and indexed queries | Partial | Neo4j persistence, unique IDs, and core entity indexes are implemented. A live Neo4j run, `PROFILE` plans, scale testing, and p50/p95 latency measurements are still needed before claiming fast queries. |
| Agent with graph context | Partial | Gemini receives bounded, evidence-labelled advisory and topology context and may propose quarantined links. It is not a broad autonomous operations agent and cannot write trusted facts. |
| Domain model choice | Partial | Gemini is the configured remote proposal model with fallback models. A self-hosted/Hugging Face model and vector embedding/cosine retrieval are not implemented; they are optional comparison directions, not current capabilities. |
| Use topology as a hard path gate | Not yet covered | Topology is ingested and passed as context, but the deterministic quarantine gate does not yet require a `CAN_REACH` path between the affected components before accepting a CVE candidate for review. Do not claim disconnected paths are automatically rejected. |
| Risk reflects deployment topology | Partial | The baseline uses exact affected CVE/package/version pairs; topology and asset criticality do not currently enter the deterministic score. Gemini's scenario preview is separate and uncalibrated. |
| Hallucination and determinism evidence | Partial | Rule/ID/evidence gates and a five-case deterministic fixture exist. This is not a live-model hallucination benchmark, independent citation review, or proof of zero hallucinations. |
| Compare with and without the graph | Not yet demonstrated | `eval/` reports deterministic fixture verdicts only. Run a labelled, held-out paired evaluation with the same model, prompt, source cutoff, token budget, and output schema in both arms; report claim support, accuracy, abstention, latency, and tokens. |
| Team ownership rather than one-person work | Proposed, not evidenced | `TEAM_ROLES.md` defines responsibility areas but has no actual assignments or contribution evidence. Assign a real owner and demo segment to each team member. |
| Show full design and system | Partial | Architecture, domain, ontology, data/query design, evaluation protocol, and a video script exist. The demo script must be followed by a recorded end-to-end run; a script is not a video. |
| Full repository handoff | Ready as source folder | The project folder contains source, data, ontology, docs, and scripts. Create and inspect a clean package/ZIP without `.env` before submission; include benchmark output and a README. |

## Honest claims for the presentation

- The graph links are derived from repository declarations and the explicit topology fixture. A declared topology edge is not telemetry or proof of a live route.
- OSV determines the package/version advisory match; NVD enriches CVE records and does not establish package applicability.
- Deterministic behavior covers normalization, validation, graph projection, and the displayed score formula for fixed source responses. Gemini output remains probabilistic and quarantined.
- The 5/5 fixture result describes five authored rule cases only. It does not demonstrate that the knowledge graph improves an LLM or reduces hallucinations.
- Do not claim low query latency until a connected Neo4j deployment is measured with representative graph sizes and captured query plans.
