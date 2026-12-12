# Six proposed team roles

These are ownership boundaries, not claims that six people contributed.

1. Ontology engineer: Turtle, SHACL, registry; contract stable semantic IDs.
2. Data engineer: manifest/SBOM/advisory adapters; contract normalized records with provenance.
3. Graph engineer: Neo4j projection, indexes, parameterized repository queries.
4. Temporal engineer: change events, idempotency, invalidation, decision transitions.
5. AI/context engineer: task resolution, proposal schema, quarantine, approved tools; no trusted writes.
6. Dashboard/evaluation engineer: API, UX, labelled benchmark, repeatable result export.

Integration flow: normalized records → ontology/provenance gate → trusted graph interface → context resolver → deterministic evaluator → API/dashboard and evaluation.
