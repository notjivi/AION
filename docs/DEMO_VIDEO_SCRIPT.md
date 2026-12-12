# Four-minute AION/VERITAS demo

Record one continuous screen capture of a fresh local API session. Use the repository URL, branch, and manifest folder agreed by the team. Configure Neo4j and Gemini before recording if those integrations are going to be shown. Never show `.env` or API keys. Keep the submitted code and source dataset available as the complete repository handoff.

## 0:00–0:35 — Domain and problem

Say: “We chose software supply-chain security. A package alert alone is not enough: we need the repository, exact manifest/version, advisory evidence, and any documented paths between components to know what context an agent can rely on.” Briefly show `docs/DOMAIN_AND_USE_CASE.md` or the dashboard title and state why graph relationships fit the problem.

## 0:35–1:15 — Data and ingestion

Enter the public GitHub repository and `vulnerable/` manifest scope. Start the scan. Explain that AION reads manifests and topology metadata without executing repository code; exact package versions are matched through OSV and returned CVEs are enriched through NVD. Point out the source status and repository revision.

## 1:15–2:00 — Ontology and graph

Show repository → component → manifest → package occurrence → package → vulnerability → evidence. Identify the dashed blue `CAN_REACH` paths as declarations from `infra_topology.json`, with protocol/port and source filename. Show the isolated HR portal remains disconnected. Explain that a manifest alone cannot prove a runtime call and that these fixture links are not live network telemetry.

## 2:00–2:40 — Context and Gemini boundary

Show the bounded finding context and run Gemini if the service is available. Explain that it can propose a `MAY_ENABLE` relation only between known findings and supplied evidence IDs. Show proposal status as quarantined/review-required; it cannot write a trusted fact. If all configured models are unavailable, show the explicit unavailable result and narrate the pre-recorded request/response only if that recording is labelled as a prior run.

## 2:40–3:15 — Impact and action

Show the baseline exposure index, the candidate scenario preview, and the mitigations. State that the baseline is a transparent, uncalibrated prioritization formula—not CVSS, probability, or a final security decision. Explain which source-backed package/version finding leads to each suggested remediation.

## 3:15–3:40 — Update lifecycle

Press **Update knowledge graph**. Show the commit status, dependency/advisory additions or removals, NVD status/counts, timestamp, and scan ID. Explain that this is user-triggered refresh; it is not an unattended webhook service or a durable event archive.

## 3:40–4:00 — Evidence and limits

Show `eval/results.md`: five authored deterministic rule cases passed. Say explicitly that this is not a live Gemini benchmark or a with/without graph experiment. Close with the next evaluation: same held-out questions, model, prompt, source cutoff, and context budget in both arms; compare accuracy, evidence support, unsupported claims, abstention, latency, and tokens. Show the actual team members and each person's owned section—role titles alone do not prove team contribution.

## Recording checklist

- Restart `python -m aion.api` from the current project folder so updated routes and topology ingestion are loaded.
- Confirm the graph backend label says Neo4j if claiming persisted Neo4j results; otherwise call it the in-memory projection.
- Refresh once and capture the component paths from `infra_topology.json`.
- Do not imply the deterministic five-case fixture is a hallucination score or a no-graph comparison.
- Keep `.env`, keys, private repository URLs, and account details out of the recording.
