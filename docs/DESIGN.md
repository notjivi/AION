# Design

```mermaid
flowchart LR
 A[Repo + SBOM + advisories + synthetic topology] --> B[Phase 1 trusted facts]
 B --> C[Ontology and evidence validation]
 D[Untrusted proposal] --> E[Phase 2 quarantine]
 E -->|review only| B
 B --> F[Phase 3 VERITAS rules]
 F --> G[PREVENT guardrail]
 F --> H[COUNTERFACTUAL remediation]
 F --> I[Context package and dashboard]
 J[Change event] --> C --> F
```

The five ontology layers are (1) vulnerability/threat intelligence, (2) neuro-symbolic chaining, (3) MNEMOSYNE provenance/evidence, (4) supply chain/topology, (5) decision assurance. Python's deterministic core is executable authority. RDF and SHACL formalize semantics; Neo4j is a planned indexed projection, not required for offline use.

Failure handling: required evidence missing → abstain; absent/patched condition → break only the modeled chain; missing topology → no deployment assertion; provider outage → deterministic offline fixture remains usable.
