# Ontology reference

Version 1.0.0 is in `ontology/aion.ttl`; proposed shapes are in `ontology/shapes.shacl.ttl`. Classes: Vulnerability, Advisory, Package, PackageVersion, Trigger, Impact, Chain, Proposal, Evidence, Claim, Repository, DependencyOccurrence, Service, NetworkPath, IAMRole, Permission, Asset, SecurityControl, Assessment, Decision, ChangeEvent.

| Relationship | Domain → range | Semantics |
|---|---|---|
| HAS_TRIGGER | Vulnerability → Trigger | condition relevant to exploit |
| HAS_IMPACT | Vulnerability → Impact | modeled postcondition |
| SATISFIES_PREREQUISITE | Impact → Trigger | compatible effect/precondition |
| REQUIRES_PREREQUISITE | Vulnerability → Trigger | necessary condition |
| MAY_ENABLE | Vulnerability → Vulnerability | hypothesis pending validation |
| DEPENDS_ON | domain-specific | dependency edge |
| AFFECTS | advisory/vulnerability → target | applicability |
| INTERRUPTED_BY | path → control | modeled control interruption |
| SUPPORTED_BY | Claim → Evidence | provenance support |
| SUPERSEDES / INVALIDATES | temporal entities | replacement or downstream invalidation |

Rule catalogue: R-CHAIN-001 requires both conditions and compatible prerequisites; R-EVIDENCE-001 abstains if transition support is missing; R-CONTROL-001 honors active modeled controls; R-TEMPORAL-001 patched condition breaks the chain; R-SCOPE-001 forbids deployment inference. Shapes exist but PySHACL execution is not implemented.
