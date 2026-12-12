# Domain and use case

## Scope
AION models vulnerabilities, package occurrences, repositories, services, network paths, identities, permissions, security controls, evidence, and decisions. It does not execute exploits or infer that the sample application runs Ivanti.

## Why cybersecurity and a graph
Security significance depends on relationships and time. One weakness may satisfy another weakness's prerequisite; downstream impact depends on service reachability, identity permissions, controls, and current evidence. Graph traversal makes multi-hop relationships explicit, while temporal provenance supports reassessment when facts change.

## Competency questions
1. Is a package version applicable to an advisory?
2. Can one vulnerability's effect satisfy another's prerequisite?
3. What evidence supports each transition?
4. Does missing or conflicting evidence require abstention?
5. Does a control interrupt a modeled path?
6. Which decisions depend on a changed or withdrawn claim?

## Cases
The real example is the independently sourced Ivanti pair CVE-2023-46805 (authentication bypass) and CVE-2024-21887 (authenticated command injection). Both were disclosed in January 2024; chain ordering represents prerequisite logic. CERT-EU and NCSC references support the combined relationship. It is not connected to the sample payment repository.

The separate SIM-VULN-001/SIM-VULN-002 composite is explicitly fictional. It models effect-to-prerequisite compatibility and never adds severity scores. Synthetic topology is labeled in `data/topology.json`.
