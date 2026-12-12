"""Optional Neo4j persistence for normalized repo, dependency, advisory, and hypothesis facts."""
from aion.config import load_local_env
from aion.core import digest
import json
import os

class Neo4jGraphStore:
    def __init__(self,driver,database): self.driver=driver; self.database=database
    @classmethod
    def connect_from_env(cls):
        load_local_env()
        uri=os.getenv("NEO4J_URI"); user=os.getenv("NEO4J_USERNAME"); password=os.getenv("NEO4J_PASSWORD")
        if not (uri and user and password): return None,"NOT_CONFIGURED"
        try:
            from neo4j import GraphDatabase
            driver=GraphDatabase.driver(uri,auth=(user,password),connection_timeout=8)
            driver.verify_connectivity()
            return cls(driver,os.getenv("NEO4J_DATABASE","neo4j")),"CONNECTED"
        except ImportError: return None,"DRIVER_MISSING"
        except Exception as e: return None,"CONNECTION_FAILED:"+type(e).__name__
    def close(self): self.driver.close()
    def ensure_schema(self):
        statements=[
          "CREATE CONSTRAINT aion_repo_id IF NOT EXISTS FOR (n:SoftwareRepository) REQUIRE n.id IS UNIQUE",
          "CREATE CONSTRAINT aion_dependency_id IF NOT EXISTS FOR (n:DependencyOccurrence) REQUIRE n.id IS UNIQUE",
          "CREATE CONSTRAINT aion_manifest_id IF NOT EXISTS FOR (n:Manifest) REQUIRE n.id IS UNIQUE",
          "CREATE CONSTRAINT aion_service_id IF NOT EXISTS FOR (n:Service) REQUIRE n.id IS UNIQUE",
          "CREATE CONSTRAINT aion_package_id IF NOT EXISTS FOR (n:Package) REQUIRE n.id IS UNIQUE",
          "CREATE CONSTRAINT aion_vulnerability_id IF NOT EXISTS FOR (n:Vulnerability) REQUIRE n.id IS UNIQUE",
          "CREATE CONSTRAINT aion_evidence_id IF NOT EXISTS FOR (n:Evidence) REQUIRE n.id IS UNIQUE",
          "CREATE CONSTRAINT aion_snapshot_id IF NOT EXISTS FOR (n:GraphSnapshot) REQUIRE n.id IS UNIQUE",
          "CREATE INDEX aion_dependency_lookup IF NOT EXISTS FOR (n:DependencyOccurrence) ON (n.ecosystem,n.name,n.version)",
          "CREATE INDEX aion_package_lookup IF NOT EXISTS FOR (n:Package) ON (n.ecosystem,n.name)",
          "CREATE INDEX aion_vulnerability_cve IF NOT EXISTS FOR (n:Vulnerability) ON (n.cve_id)",
          "CREATE INDEX aion_service_path IF NOT EXISTS FOR (n:Service) ON (n.path)",
          "CREATE INDEX aion_snapshot_repo_checked IF NOT EXISTS FOR (n:GraphSnapshot) ON (n.repository_id,n.last_checked_at)",
        ]
        with self.driver.session(database=self.database) as s:
            for statement in statements: s.run(statement).consume()
    def write_scan(self,scan):
        self.ensure_schema()
        repo=scan["repository"]; scan_id=scan["scan_id"]
        deps=[]; affects=[]; manifests={}; services={}
        graph=scan.get("graph") or {}; graph_nodes=graph.get("nodes",[]); graph_edges=graph.get("edges",[])
        service_by_manifest={str(e.get("to")):str(e.get("from")) for e in graph_edges if e.get("type")=="HAS_MANIFEST"}
        for n in graph_nodes:
            if n.get("type")=="Service": services[n["id"]]={"id":n["id"],"name":n.get("label",n["id"]),"path":n.get("path","."),"description":n.get("description","")}
            elif n.get("type")=="Manifest":
                sid=service_by_manifest.get(str(n["id"]))
                if sid: manifests[n["id"]]={"id":n["id"],"path":n.get("path",n.get("label",n["id"])),"service_id":sid}
        reachability=[{"from":e["from"],"to":e["to"],"label":e.get("label","SCENARIO_PATH"),"description":e.get("description",""),"source_file":e.get("source_file"),"protocol":e.get("protocol"),"port":e.get("port")} for e in graph_edges if e.get("type")=="CAN_REACH"]
        nvd_links=[]
        nvd_by_id={r.get("id"):r for r in scan.get("nvd_records",[]) if r.get("id")}
        for v in scan.get("vulnerabilities",[]):
            for cve in v.get("cve_ids",[]):
                record=nvd_by_id.get(cve)
                if not record: continue
                cvss=record.get("cvss") or {}
                nvd_links.append({"id":record["evidence_id"],"vulnerability_id":v["id"],"cve_id":cve,"url":record.get("url"),"modified":record.get("last_modified"),"published":record.get("published"),"status":record.get("status"),"description":record.get("description",""),"cvss_version":cvss.get("version"),"cvss_score":cvss.get("score"),"cvss_severity":cvss.get("severity"),"cvss_vector":cvss.get("vector"),"weaknesses":record.get("weaknesses",[])})
        sources=scan.get("source_fingerprints",{})
        snapshot={"id":scan_id,"created_at":scan.get("created_at"),"checked_at":scan.get("updated_at"),"repo_id":repo["id"],"commit_sha":repo.get("commit_sha"),"github_fingerprint":sources.get("github",""),"osv_fingerprint":sources.get("osv",""),"nvd_fingerprint":sources.get("nvd",""),"changes_json":json.dumps(scan.get("update_summary",{}),sort_keys=True),"dependency_count":len(scan.get("dependencies",[])),"advisory_count":len(scan.get("vulnerabilities",[])),"nvd_status":(scan.get("nvd_status") or {}).get("status","UNKNOWN")}
        for d in scan["dependencies"]:
            dep_id=d["dependency_id"]
            source=d.get("source_file") or "unknown-manifest"
            manifest_id=next((m["id"] for m in manifests.values() if m["path"]==source),"MANIFEST-"+digest([repo["id"],source])[:16])
            service_id=manifests.get(manifest_id,{}).get("service_id")
            if not service_id:
                parent=source.rsplit("/",1)[0] if "/" in source else ""
                service_path=parent or "."
                service_id="SERVICE-"+digest([repo["id"],service_path])[:16]
                services.setdefault(service_id,{"id":service_id,"name":parent.rsplit("/",1)[-1] if parent else "Repository root","path":service_path})
                manifests.setdefault(manifest_id,{"id":manifest_id,"path":source,"service_id":service_id})
            deps.append({"id":dep_id,"name":d["name"],"ecosystem":d["ecosystem"],"version":d.get("version"),"source_file":source,"manifest_id":manifest_id,"direct":d["direct"]})
        for v in scan["vulnerabilities"]:
            for match in v["matches"]:
                affects.append({"dependency_id":match["dependency_id"],"vulnerability_id":v["id"],"evidence_id":v["evidence_id"],"matched_version":match["version"]})
        def tx_write(tx):
            tx.run("MERGE (r:SoftwareRepository {id:$id}) SET r.name=$name,r.url=$url,r.branch=$branch,r.scan_id=$scan_id,r.commit_sha=$commit",id=repo["id"],name=repo["name"],url=repo["url"],branch=repo["branch"],scan_id=scan_id,commit=repo.get("commit_sha"))
            tx.run("MERGE (g:GraphSnapshot {id:$id}) ON CREATE SET g.created_at=$created_at SET g.last_checked_at=$checked_at,g.repository_id=$repo_id,g.commit_sha=$commit_sha,g.github_fingerprint=$github_fingerprint,g.osv_fingerprint=$osv_fingerprint,g.nvd_fingerprint=$nvd_fingerprint,g.changes_json=$changes_json,g.dependency_count=$dependency_count,g.advisory_count=$advisory_count,g.nvd_status=$nvd_status WITH g MATCH (r:SoftwareRepository {id:$repo_id}) MERGE (r)-[:HAS_GRAPH_SNAPSHOT]->(g)",**snapshot)
            tx.run("UNWIND $items AS x MATCH (r:SoftwareRepository {id:$repo_id}) MERGE (s:Service {id:x.id}) SET s.name=x.name,s.path=x.path,s.description=x.description,s.scan_id=$scan_id MERGE (r)-[:HAS_SERVICE {scan_id:$scan_id}]->(s)",items=list(services.values()),repo_id=repo["id"],scan_id=scan_id)
            tx.run("UNWIND $items AS x MATCH (s:Service {id:x.service_id}) MERGE (m:Manifest {id:x.id}) SET m.path=x.path,m.scan_id=$scan_id MERGE (s)-[:HAS_MANIFEST {scan_id:$scan_id}]->(m)",items=list(manifests.values()),scan_id=scan_id)
            tx.run("UNWIND $items AS x MERGE (d:DependencyOccurrence {id:x.id}) SET d.name=x.name,d.ecosystem=x.ecosystem,d.version=x.version,d.source_file=x.source_file,d.direct=x.direct WITH d,x MATCH (r:SoftwareRepository {id:$repo_id}) MATCH (m:Manifest {id:x.manifest_id}) MERGE (r)-[:HAS_DEPENDENCY {scan_id:$scan_id}]->(d) MERGE (m)-[:DECLARES_DEPENDENCY {scan_id:$scan_id}]->(d) MERGE (p:Package {id:x.ecosystem+':'+x.name}) SET p.name=x.name,p.ecosystem=x.ecosystem MERGE (d)-[:USES_PACKAGE]->(p)",items=deps,repo_id=repo["id"],scan_id=scan_id)
            tx.run("UNWIND $items AS x MERGE (v:Vulnerability {id:x.id}) SET v.cve_ids=x.cve_ids,v.cve_id=x.cve_id,v.summary=x.summary,v.modified=x.modified,v.scan_id=$scan_id MERGE (e:Evidence {id:x.evidence_id}) SET e.url=x.evidence_url,e.source='OSV',e.scan_id=$scan_id",items=[{"id":v["id"],"cve_ids":v["cve_ids"],"cve_id":(v.get("cve_ids") or [v["id"]])[0],"summary":v["summary"],"modified":v["modified"],"evidence_id":v["evidence_id"],"evidence_url":v["evidence_url"]} for v in scan["vulnerabilities"]],scan_id=scan_id)
            tx.run("UNWIND $items AS x MATCH (d:DependencyOccurrence {id:x.dependency_id}) MATCH (v:Vulnerability {id:x.vulnerability_id}) MATCH (e:Evidence {id:x.evidence_id}) MERGE (d)-[a:AFFECTED_BY {scan_id:$scan_id}]->(v) SET a.matched_version=x.matched_version MERGE (v)-[:SUPPORTED_BY {scan_id:$scan_id}]->(e)",items=affects,scan_id=scan_id)
            if nvd_links:
                tx.run("UNWIND $items AS x MATCH (v:Vulnerability {id:x.vulnerability_id}) MERGE (e:Evidence {id:x.id}) SET e.source='NVD',e.cve_id=x.cve_id,e.url=x.url,e.modified=x.modified,e.published=x.published,e.status=x.status,e.description=x.description,e.cvss_version=x.cvss_version,e.cvss_score=x.cvss_score,e.cvss_severity=x.cvss_severity,e.cvss_vector=x.cvss_vector,e.weaknesses=x.weaknesses,e.scan_id=$scan_id MERGE (v)-[:SUPPORTED_BY {scan_id:$scan_id}]->(e)",items=nvd_links,scan_id=scan_id)
            paths=reachability
            tx.run("UNWIND $items AS x MATCH (a:Service {id:x.from}) MATCH (b:Service {id:x.to}) MERGE (a)-[r:CAN_REACH {scan_id:$scan_id,label:x.label}]->(b) SET r.scenario_only=true,r.description=x.description,r.source_file=x.source_file,r.protocol=x.protocol,r.port=x.port",items=paths,scan_id=scan_id)
        with self.driver.session(database=self.database) as s: s.execute_write(tx_write)
        return self.read_scan(repo["id"],scan_id,graph)
    def write_hypotheses(self,scan,hypotheses):
        items=[]
        for h in hypotheses:
            if h.get("gate_status")=="REJECTED": continue
            items.append({"id":h["proposal_id"],"from":h["subject"],"to":h["object"],"evidence_ids":h.get("evidence_ids",[]),"statement":h.get("statement",""),"impact_level":h.get("impact_level","MODERATE"),"impact_summary":h.get("impact_summary","")})
        if items:
            cypher="UNWIND $items AS x MATCH (a:Vulnerability {id:x.from}) MATCH (b:Vulnerability {id:x.to}) MERGE (a)-[r:MAY_ENABLE {proposal_id:x.id}]->(b) SET r.scan_id=$scan_id,r.validation_status='QUARANTINED',r.evidence_ids=x.evidence_ids,r.statement=x.statement,r.impact_level=x.impact_level,r.impact_summary=x.impact_summary,r.proposed_by='Gemini'"
            with self.driver.session(database=self.database) as s:s.run(cypher,items=items,scan_id=scan["scan_id"]).consume()
        return self.read_scan(scan["repository"]["id"],scan["scan_id"],scan.get("graph"))
    def read_scan(self,repo_id,scan_id,source_graph=None):
        query="MATCH (r:SoftwareRepository {id:$repo_id})-[hd:HAS_DEPENDENCY {scan_id:$scan_id}]->(d:DependencyOccurrence) OPTIONAL MATCH (d)-[:USES_PACKAGE]->(p:Package) OPTIONAL MATCH (d)-[a:AFFECTED_BY {scan_id:$scan_id}]->(v:Vulnerability) OPTIONAL MATCH (v)-[:SUPPORTED_BY {scan_id:$scan_id}]->(e:Evidence) RETURN r,d,p,a,v,e ORDER BY d.name,v.id"
        nodes={}; edges=[]
        with self.driver.session(database=self.database) as s:
            root=s.run("MATCH (r:SoftwareRepository {id:$repo_id}) RETURN r",repo_id=repo_id).single()
            if root:
                r=root["r"];nodes[r["id"]]={"id":r["id"],"type":"SoftwareRepository","label":r.get("name",r["id"])}
            for row in s.run(query,repo_id=repo_id,scan_id=scan_id):
                r=row["r"]; d=row["d"]; p=row["p"]; v=row["v"];e=row["e"]
                nodes[r["id"]]={"id":r["id"],"type":"SoftwareRepository","label":r.get("name",r["id"])}
                nodes[d["id"]]={"id":d["id"],"type":"DependencyOccurrence","label":d["name"]+"@"+str(d.get("version") or "unresolved")}
                if p:
                    nodes[p["id"]]={"id":p["id"],"type":"Package","label":p["name"]}
                    edges.append({"from":d["id"],"to":p["id"],"type":"USES_PACKAGE"})
                if v:
                    nodes[v["id"]]={"id":v["id"],"type":"Vulnerability","label":(v.get("cve_ids") or [v["id"]])[0]}
                    edges.append({"from":d["id"],"to":v["id"],"type":"AFFECTED_BY"})
                if e:
                    nodes[e["id"]]={"id":e["id"],"type":"Evidence","label":e.get("source",e["id"]),"source":e.get("source"),"url":e.get("url"),"modified":e.get("modified")}
                    edges.append({"from":v["id"],"to":e["id"],"type":"SUPPORTED_BY"})
            # Match by runtime type so an empty store does not emit Neo4j's
            # unknown-relationship-type warning on first repository scans.
            hq="MATCH (a:Vulnerability)-[m]->(b:Vulnerability) WHERE type(m)='MAY_ENABLE' RETURN a,m,b"
            for row in s.run(hq):
                a=row["a"];b=row["b"];m=row["m"]
                if m.get("scan_id")!=scan_id or m.get("validation_status")!="QUARANTINED": continue
                nodes.setdefault(a["id"],{"id":a["id"],"type":"Vulnerability","label":(a.get("cve_ids") or [a["id"]])[0]})
                nodes.setdefault(b["id"],{"id":b["id"],"type":"Vulnerability","label":(b.get("cve_ids") or [b["id"]])[0]})
                edges.append({"from":a["id"],"to":b["id"],"type":"MAY_ENABLE","status":"QUARANTINED","evidence_ids":m.get("evidence_ids",[]),"impact_level":m.get("impact_level","MODERATE"),"impact_summary":m.get("impact_summary","")})
            sq="MATCH (a)-[r]->(b) WHERE type(r) IN ['HAS_SERVICE','HAS_MANIFEST','CAN_REACH'] RETURN a,r,b"
            for row in s.run(sq):
                a=row["a"];b=row["b"];rel=row["r"]
                if rel.get("scan_id")!=scan_id: continue
                atype="SoftwareRepository" if "SoftwareRepository" in a.labels else ("Service" if "Service" in a.labels else "Manifest")
                btype="Service" if "Service" in b.labels else "Manifest"
                aname=a.get("name",a.get("path",a.get("id")));bname=b.get("name",b.get("path",b.get("id")))
                nodes[a["id"]]={"id":a["id"],"type":atype,"label":aname,"path":a.get("path"),"description":a.get("description","")}
                nodes[b["id"]]={"id":b["id"],"type":btype,"label":bname,"path":b.get("path")}
                typ=rel.type
                edge={"from":a["id"],"to":b["id"],"type":typ}
                if typ=="CAN_REACH": edge.update({"status":"DECLARED_TOPOLOGY","label":rel.get("label","SCENARIO_PATH"),"description":rel.get("description",""),"source_file":rel.get("source_file"),"protocol":rel.get("protocol"),"port":rel.get("port")})
                edges.append(edge)
            # Manifest-to-dependency edges are read from their persisted relationship.
            dq="MATCH (m:Manifest)-[r]->(d:DependencyOccurrence) WHERE type(r)='DECLARES_DEPENDENCY' RETURN m,r,d"
            for row in s.run(dq):
                m=row["m"];rel=row["r"];d=row["d"]
                if rel.get("scan_id")!=scan_id: continue
                nodes[m["id"]]={"id":m["id"],"type":"Manifest","label":m.get("path",m["id"]),"path":m.get("path")}
                nodes[d["id"]]={"id":d["id"],"type":"DependencyOccurrence","label":d.get("name",d["id"])+"@"+str(d.get("version") or "unresolved")}
                edges.append({"from":m["id"],"to":d["id"],"type":"DECLARES_DEPENDENCY"})
        return {"nodes":list(nodes.values()),"edges":edges,"backend":"neo4j"}
