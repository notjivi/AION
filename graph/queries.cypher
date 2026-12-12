// Parameterized dependency applicability lookup
MATCH (r:SoftwareRepository {id:$repository_id})-[:HAS_DEPENDENCY]->(d:DependencyOccurrence)-[:USES_PACKAGE]->(p:Package)<-[:AFFECTS]-(v:Vulnerability)
WHERE d.version IN v.affected_versions
RETURN r.id,p.name,d.version,v.cve_id ORDER BY v.cve_id;
// Bounded evidence-backed prerequisite chain
MATCH (a:Vulnerability {id:$first})-[:HAS_IMPACT]->(i:Impact)-[s:SATISFIES_PREREQUISITE]->(t:Trigger)<-[:REQUIRES_PREREQUISITE]-(b:Vulnerability {id:$second})
WHERE s.validation_status='VALIDATED' RETURN a.id,b.id,s.evidence_ids;
