# Self-maintaining graph

Operational now: deterministic patch simulation followed by reevaluation, plus a user-triggered GitHub/OSV refresh with CVE-scoped NVD enrichment and optional Neo4j snapshot writes. Assessment identifiers and canonical hashes are stable for the same inputs. `aion.core` exposes a structured context snapshot. This is button-driven refresh, not unattended live change detection.

Production lifecycle: detect repository/lockfile/SBOM/advisory change; emit immutable idempotent event; validate ontology and provenance; update graph transactionally; identify dependent claims and decisions; reevaluate; retain prior temporal state and audit transition. Retractions close validity intervals rather than deleting history.

Not operational: webhook/polling, durable event log, dependency invalidation traversal, durable source withdrawal processing, and a complete immutable archive of historical source payloads. Neo4j history currently includes scan-tagged relationships and snapshot metadata, while shared vulnerability/evidence node properties can be updated by a later scan. See `GRAPH_UPDATE_AND_DETERMINISM.md` for exact limits and failure behavior.
