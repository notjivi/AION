"""Read-only GitHub manifest inventory. Never clones or executes repository code."""
import json
import os
import re
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from aion.config import load_local_env

MAX_TREE_ITEMS=20000
MAX_MANIFESTS=20
MAX_FILE_BYTES=2_000_000
MAX_TOTAL_BYTES=8_000_000
MAX_SCENARIO_BYTES=256_000
MAX_DEPENDENCIES=500
GH_API="https://api.github.com"

class IngestError(ValueError): pass

def parse_github_url(value):
    u=urlsplit(value.strip())
    if u.scheme!="https" or u.hostname not in ("github.com","www.github.com") or u.username or u.password or u.port not in (None,443):
        raise IngestError("Use a public https://github.com/owner/repository URL.")
    parts=[x for x in u.path.split("/") if x]
    if len(parts)!=2 or any(x in (".","..") for x in parts): raise IngestError("Enter a GitHub repository URL, not a file, issue, or subdirectory URL.")
    owner,reponame=parts
    if reponame.endswith(".git"): reponame=reponame[:-4]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+",owner) or not re.fullmatch(r"[A-Za-z0-9_.-]+",reponame): raise IngestError("Repository URL contains unsupported characters.")
    return owner,reponame

def _get_json(url,github=False):
    headers={"User-Agent":"AION-Veritas/0.2","Accept":"application/vnd.github+json" if github else "application/json"}
    if github:
        headers["X-GitHub-Api-Version"]="2026-03-10"
        token=os.getenv("GITHUB_TOKEN")
        if token: headers["Authorization"]="Bearer "+token
    req=Request(url,headers=headers)
    try:
        with urlopen(req,timeout=20) as r: return json.loads(r.read())
    except HTTPError as e:
        if github and e.code==404: raise IngestError("Repository not found, private, or not readable. This flow is intended for public repositories.")
        if e.code==403 and github: raise IngestError("GitHub rate limit or access restriction. Configure a read-only GITHUB_TOKEN and retry.")
        raise IngestError(f"Source service returned HTTP {e.code}.")
    except (URLError,TimeoutError) as e: raise IngestError(f"Could not reach source service: {type(e).__name__}.")

def _raw_text(owner,repo,branch,path):
    # Build raw URL from validated owner/repo plus a path returned by GitHub's tree API.
    url=f"https://raw.githubusercontent.com/{quote(owner,safe='')}/{quote(repo,safe='')}/{quote(branch,safe='/')}/{quote(path,safe='/')}"
    headers={"User-Agent":"AION-Veritas/0.2","Accept":"application/vnd.github.raw"}
    token=os.getenv("GITHUB_TOKEN")
    if token: headers["Authorization"]="Bearer "+token
    req=Request(url,headers=headers)
    try:
        with urlopen(req,timeout=20) as r:
            raw=r.read(MAX_FILE_BYTES+1)
    except (HTTPError,URLError,TimeoutError) as e: raise IngestError(f"Could not read manifest {path}: {type(e).__name__}.")
    if len(raw)>MAX_FILE_BYTES: raise IngestError(f"Manifest {path} exceeds the per-file size limit.")
    return raw.decode("utf-8-sig","replace")

def _python_req(text,source):
    out=[]
    for line in text.splitlines():
        line=line.split("#",1)[0].strip()
        if not line or line.startswith(("-","http","git+")): continue
        m=re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(.*)$",line)
        if not m: continue
        name=m.group(1).lower().replace("_","-"); spec=m.group(2).strip()
        exact=re.fullmatch(r"==\s*([A-Za-z0-9_.+!-]+)",spec)
        out.append({"name":name,"ecosystem":"PyPI","version":exact.group(1) if exact else None,"source_file":source,"direct":True,"version_spec":spec or "unspecified"})
    return out

def _pyproject(text,source):
    out=[]
    # TOML dependency strings are sufficient for a safe inventory parser; no package code is run.
    for raw in re.findall(r"[\"']([A-Za-z0-9_.-]+(?:\[[^]]+\])?[^\"']*)[\"']",text):
        if ">" not in raw and "<" not in raw and "=" not in raw: continue
        m=re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(.*)$",raw.strip())
        if not m: continue
        spec=m.group(2).split(";",1)[0].strip(); exact=re.fullmatch(r"==\s*([A-Za-z0-9_.+!-]+)",spec)
        out.append({"name":m.group(1).lower().replace("_","-"),"ecosystem":"PyPI","version":exact.group(1) if exact else None,"source_file":source,"direct":True,"version_spec":spec or "unspecified"})
    return out

def _package_json(text,source):
    try: data=json.loads(text)
    except json.JSONDecodeError: return []
    out=[]
    for section in ("dependencies","devDependencies","optionalDependencies"):
        for name,version in (data.get(section) or {}).items():
            exact=re.fullmatch(r"\s*(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)\s*",str(version))
            out.append({"name":name,"ecosystem":"npm","version":exact.group(1) if exact else None,"source_file":source,"direct":True,"version_spec":str(version)})
    return out

def _package_lock(text,source):
    try: data=json.loads(text)
    except json.JSONDecodeError: return []
    out=[]
    for path,item in (data.get("packages") or {}).items():
        if not path.startswith("node_modules/") or not item.get("version"): continue
        out.append({"name":item.get("name") or path[len("node_modules/"):],"ecosystem":"npm","version":str(item["version"]),"source_file":source,"direct":bool(item.get("dev") is not True and path.count("node_modules/")==1),"version_spec":str(item["version"])})
    if not data.get("packages"):
        def walk(items,prefix=""):
            for name,item in (items or {}).items():
                path=prefix+name
                if item.get("version"):
                    out.append({"name":name,"ecosystem":"npm","version":str(item["version"]),"source_file":source,"direct":not bool(prefix),"version_spec":str(item["version"])})
                walk(item.get("dependencies"),path+"/node_modules/")
        walk(data.get("dependencies"))
    return out

def inventory_dependencies(files):
    found=[]
    for name,text in files.items():
        base=name.rsplit("/",1)[-1].lower()
        if base.startswith("requirements") and base.endswith(".txt"): found.extend(_python_req(text,name))
        elif base=="pyproject.toml": found.extend(_pyproject(text,name))
        elif base=="package.json": found.extend(_package_json(text,name))
        elif base=="package-lock.json": found.extend(_package_lock(text,name))
    dedup={}
    for d in found:
        # Preserve package occurrences across services/manifests. Their file
        # location is part of the dependency identity used by the graph.
        key=(d["ecosystem"],d["name"].lower(),d["version"] or "",d["source_file"])
        if key not in dedup or d["direct"]: dedup[key]=d
    return list(dedup.values())[:MAX_DEPENDENCIES]

def fetch_repo_manifests(repo_url,branch=None,path_prefix=None):
    load_local_env()
    owner,repo=parse_github_url(repo_url)
    if path_prefix is not None:
        if not isinstance(path_prefix,str): raise IngestError("Manifest folder must be a repository-relative path.")
        path_prefix=path_prefix.strip().replace("\\","/")
        if path_prefix.startswith("/") or any(x in (".","..") for x in path_prefix.strip("/").split("/")) or (path_prefix.strip("/") and not re.fullmatch(r"[A-Za-z0-9_.@/-]+",path_prefix.strip("/"))):
            raise IngestError("Manifest folder must be a safe repository-relative path, such as vulnerable/.")
        path_prefix=path_prefix.strip("/")
        if not path_prefix: path_prefix=None
    meta=_get_json(f"{GH_API}/repos/{quote(owner,safe='')}/{quote(repo,safe='')}",True)
    if meta.get("private") and not os.getenv("GITHUB_TOKEN"): raise IngestError("A private repository requires a read-only GITHUB_TOKEN with Contents: read permission.")
    actual_branch=branch or meta.get("default_branch")
    if not actual_branch: raise IngestError("GitHub did not return a default branch.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}",actual_branch) or ".." in actual_branch or "//" in actual_branch or actual_branch.endswith("/"):
        raise IngestError("Branch name has unsupported characters.")
    tree=_get_json(f"{GH_API}/repos/{quote(owner,safe='')}/{quote(repo,safe='')}/git/trees/{quote(actual_branch,safe='')}?recursive=1",True)
    if tree.get("truncated"): raise IngestError("Repository tree is too large for a complete safe scan; use a smaller repository or dedicated scanner.")
    if len(tree.get("tree",[]))>MAX_TREE_ITEMS: raise IngestError("Repository tree exceeds AION's 20,000-entry safety cap.")
    candidates=[];scenario_path=None;topology_path=None
    for item in tree.get("tree",[])[:MAX_TREE_ITEMS]:
        if item.get("type")!="blob": continue
        path=item.get("path",""); base=path.rsplit("/",1)[-1].lower(); size=item.get("size",0)
        if base=="infra_topology.json" and isinstance(size,int) and size<=MAX_SCENARIO_BYTES:
            topology_path=path
        if path_prefix and not (path==path_prefix or path.startswith(path_prefix+"/")): continue
        if base=="aion_scenario.json" and isinstance(size,int) and size<=MAX_SCENARIO_BYTES:
            scenario_path=path
        if any(part.lower() in {"node_modules","vendor",".venv","venv","dist","build"} for part in path.split("/")): continue
        is_manifest=(base.startswith("requirements") and base.endswith(".txt")) or base in {"pyproject.toml","package.json","package-lock.json"}
        if is_manifest and isinstance(size,int) and size<=MAX_FILE_BYTES: candidates.append((path,size))
    candidates=candidates[:MAX_MANIFESTS]
    total=0; files={}
    for path,size in candidates:
        if total+size>MAX_TOTAL_BYTES: break
        files[path]=_raw_text(owner,repo,actual_branch,path); total+=size
    deps=inventory_dependencies(files)
    scenario=None
    if scenario_path:
        try:
            raw_scenario=_raw_text(owner,repo,actual_branch,scenario_path)
            if len(raw_scenario.encode("utf-8"))>MAX_SCENARIO_BYTES: raise IngestError("AION scenario file exceeds the size limit.")
            parsed=json.loads(raw_scenario)
            if not isinstance(parsed,dict) or parsed.get("schema")!="aion-scenario/v1": raise IngestError("AION scenario file has an unsupported schema.")
            services=[];service_ids=set();manifest_set=set(files)
            for item in parsed.get("services",[])[:100]:
                if not isinstance(item,dict): continue
                sid=item.get("id");manifest=item.get("manifest")
                if not isinstance(sid,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}",sid) or not isinstance(manifest,str) or manifest not in manifest_set: continue
                services.append({"id":sid,"name":str(item.get("name") or sid)[:120],"manifest":manifest,"description":str(item.get("description") or "")[:500]})
                service_ids.add(sid)
            connections=[]
            for edge in parsed.get("connections",[])[:200]:
                if not isinstance(edge,dict) or edge.get("from") not in service_ids or edge.get("to") not in service_ids: continue
                connections.append({"from":edge["from"],"to":edge["to"],"label":str(edge.get("label") or "SCENARIO_PATH")[:80],"description":str(edge.get("description") or "")[:500]})
            scenario={"path":scenario_path,"title":str(parsed.get("title") or "Repository scenario")[:160],"note":str(parsed.get("note") or "")[:1200],"services":services,"connections":connections}
        except json.JSONDecodeError as e: raise IngestError("AION scenario file contains invalid JSON.") from e
    if topology_path:
        try:
            raw_topology=_raw_text(owner,repo,actual_branch,topology_path)
            if len(raw_topology.encode("utf-8"))>MAX_SCENARIO_BYTES: raise IngestError("Infrastructure topology exceeds the size limit.")
            parsed=json.loads(raw_topology)
            if not isinstance(parsed,dict) or not isinstance(parsed.get("services",[]),list) or not isinstance(parsed.get("can_reach_edges",[]),list): raise IngestError("infra_topology.json must contain services and can_reach_edges arrays.")
            services=[];service_ids=set()
            for item in parsed.get("services",[])[:100]:
                if not isinstance(item,dict): continue
                sid=item.get("id")
                if not isinstance(sid,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}",sid): continue
                package=str(item.get("package") or "").strip().lower();version=str(item.get("package_version") or "").strip()
                matching_paths=sorted({d.get("source_file") for d in deps if package and d.get("name","").strip().lower()==package and str(d.get("version") or "").strip()==version and d.get("source_file")})
                manifest=matching_paths[0] if len(matching_paths)==1 else None
                if len(matching_paths)>1:
                    tokens={t for t in re.split(r"[^a-z0-9]+",(sid+" "+str(item.get("name") or "")).lower()) if len(t)>2 and t!="service"}
                    ranked=sorted(((len(tokens & {t for t in re.split(r"[^a-z0-9]+",path.lower()) if len(t)>2}),path) for path in matching_paths),reverse=True)
                    if ranked and ranked[0][0]>0 and (len(ranked)==1 or ranked[0][0]>ranked[1][0]): manifest=ranked[0][1]
                services.append({"id":sid,"name":str(item.get("name") or sid)[:120],"manifest":manifest,"package":package,"package_version":version,"description":"Declared in infra_topology.json"})
                service_ids.add(sid)
            manifest_owners={}
            for service in services:
                if service.get("manifest"): manifest_owners.setdefault(service["manifest"],[]).append(service)
            for owners in manifest_owners.values():
                if len(owners)>1:
                    for owner in owners: owner["manifest"]=None
            connections=[]
            for edge in parsed.get("can_reach_edges",[])[:200]:
                if not isinstance(edge,dict) or edge.get("from") not in service_ids or edge.get("to") not in service_ids or edge.get("from")==edge.get("to"): continue
                protocol=str(edge.get("protocol") or "network")[:24].upper();port=edge.get("port")
                if port is not None and (not isinstance(port,int) or not 1<=port<=65535): continue
                label=str(edge.get("label") or (protocol+(":"+str(port) if port is not None else "")))[:80]
                connections.append({"from":edge["from"],"to":edge["to"],"label":label,"protocol":protocol,"port":port,"description":"Declared reachability from "+topology_path,"source_file":topology_path})
            topology_scenario={"path":topology_path,"title":"Repository infrastructure topology","note":"CAN_REACH paths are explicit topology declarations, not inferred from dependency manifests.","services":services,"connections":connections}
            if scenario:
                known={item["id"] for item in scenario["services"]}
                topology_scenario["services"]=[item for item in topology_scenario["services"] if item["id"] not in known]
                scenario={**scenario,"services":scenario["services"]+topology_scenario["services"],"connections":scenario["connections"]+topology_scenario["connections"],"topology_path":topology_path,"note":(scenario.get("note","")+" "+topology_scenario["note"]).strip()}
            else: scenario=topology_scenario
        except json.JSONDecodeError as e: raise IngestError("infra_topology.json contains invalid JSON.") from e
    return {"repository":{"id":meta["full_name"].lower(),"name":meta["full_name"],"url":meta["html_url"],"branch":actual_branch,"commit_sha":tree.get("sha"),"private":False},"path_prefix":path_prefix,"manifest_paths":sorted(files),"dependencies":deps,"scenario":scenario,"files_scanned":len(files)+(1 if scenario_path else 0)+(1 if topology_path and topology_path!=scenario_path else 0),"source":"GitHub REST + raw manifest/topology content","code_executed":False}
