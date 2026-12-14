// Sparse revision of actual graph; wire-compatible with LXEffectiveGraph.
const object=v=>v!==null&&typeof v==="object"&&!Array.isArray(v);
const own=(v,k)=>Object.prototype.hasOwnProperty.call(v,k);
const forbidden=new Set(["__proto__","constructor","prototype"]);
export function graphEqual(a,b){
  if(a===b)return true;
  if(Array.isArray(a)&&Array.isArray(b))return a.length===b.length&&a.every((v,i)=>graphEqual(v,b[i]));
  if(object(a)&&object(b)){const keys=Object.keys(a);return keys.length===Object.keys(b).length&&keys.every(k=>own(b,k)&&graphEqual(a[k],b[k]));}
  return false;
}
const tagged=v=>Array.isArray(v)&&v.every(x=>object(x)&&typeof x.tag==="string"&&x.tag.length>0)&&new Set(v.map(x=>x.tag)).size===v.length;
const kind=v=>typeof v.type==="string"?v.type:"";
export function makeGraphEdits(base,draft){
  if(!object(base)||!object(draft))throw Error("INVALID_GRAPH");
  const result=[];
  const emit=(path,a,b)=>{
    if(!path.length||path.length>32||result.length>=2048)throw Error("GRAPH_EDIT_LIMIT");
    result.push({path,expected:a===undefined?undefined:JSON.stringify(a),value:b===undefined?undefined:JSON.stringify(b)});
  };
  function walk(path,a,b){
    if(graphEqual(a,b))return;
    if(object(a)&&object(b)){
      for(const key of [...new Set([...Object.keys(a),...Object.keys(b)])].sort()){
        if(forbidden.has(key))throw Error("INVALID_GRAPH_KEY");
        walk([...path,{key}],own(a,key)?a[key]:undefined,own(b,key)?b[key]:undefined);
      }
      return;
    }
    if(tagged(a)&&tagged(b)){
      const am=new Map(a.map(v=>[v.tag,v])),bm=new Map(b.map(v=>[v.tag,v]));
      const retained=a.filter(v=>bm.has(v.tag)).map(v=>v.tag),added=b.filter(v=>!am.has(v.tag)).map(v=>v.tag);
      if(graphEqual(b.map(v=>v.tag),[...retained,...added])){
        for(const v of a){
          const p=[...path,{tag:v.tag,kind:kind(v)}],next=bm.get(v.tag);
          if(next===undefined){emit(p,v,undefined);continue;}
          const leaf=["outbounds","endpoints"].includes(path[0]?.key)&&!["selector","urltest","chain","direct","block","dns"].includes(kind(v));
          if(kind(v)!==kind(next)||leaf){if(!graphEqual(v,next))emit(p,v,next);}
          else walk(p,v,next);
        }
        for(const v of b)if(!am.has(v.tag))emit([...path,{tag:v.tag,kind:kind(v)}],undefined,v);
        return;
      }
    }
    emit(path,a,b);
  }
  walk([],base,draft);
  return result;
}

// Read-only destination-first projection. Each ordered rule belongs to exactly
// one group. Nested rule-set references are links, not copied rules.
export function destinationGroups(rules){
  const references=rule=>{
    if(!object(rule))return [];
    const direct=typeof rule.rule_set==="string"?[rule.rule_set]:Array.isArray(rule.rule_set)?rule.rule_set.filter(v=>typeof v==="string"):[];
    return [...new Set([...direct,...(Array.isArray(rule.rules)?rule.rules.flatMap(references):[])])];
  };
  const groups=new Map();
  for(const [index,value] of rules.entries()){
    const rule=object(value)?value:{};
    const target=typeof rule.outbound==="string"?rule.outbound:typeof rule.action==="string"?rule.action:"route";
    const ruleSets=references(rule);
    const id=JSON.stringify([target,...[...ruleSets].sort()]);
    if(groups.has(id))groups.get(id).indices.push(index);
    else groups.set(id,{id,title:ruleSets.length?ruleSets.join(" + "):target,target,indices:[index],ruleSets});
  }
  return [...groups.values()];
}

const conditionFields=[["domain","array"],["domain_suffix","array"],["domain_keyword","array"],["domain_regex","array"],["ip_cidr","array"],["source_ip_cidr","array"],["port","array"],["port_range","array"],["source_port","array"],["source_port_range","array"],["network","array"],["protocol","array"],["rule_set","array"],["inbound","array"],["clash_mode","string"],["ip_version","number"],["ip_is_private","boolean"],["invert","boolean"],["type","string"],["mode","string"],["rules","array"]];
export function graphFields(scope){
  let fields=[];
  if(scope.startsWith("route.rules")||scope.startsWith("dns.rules")||scope.startsWith("route.rule_set.rules")){
    fields=scope==="route.rules"?[["action","string"],["outbound","string"],...conditionFields]:scope==="dns.rules"?[["action","string"],["server","string"],["query_type","array"],["strategy","string"],["disable_cache","boolean"],...conditionFields]:conditionFields;
  }else if(scope==="route.rule_set")fields=[["tag","string"],["type","string"],["format","string"],["url","string"],["path","string"],["http_client","string"],["update_interval","string"],["rules","array"]];
  else if(["outbounds","endpoints","inbounds","dns.servers","http_clients"].includes(scope))fields=[["tag","string"],["type","string"],["server","string"],["server_port","number"],["address","array"],["detour","string"],["domain_resolver","object"],["tls","object"],["transport","object"],["outbounds","array"],["default","string"],["mode","string"],["interval","string"],["url","string"],["tolerance","number"],["listen_port","number"],["mtu","number"]];
  else if(scope==="route")fields=[["rules","array"],["rule_set","array"],["final","string"],["default_domain_resolver","object"],["auto_detect_interface","boolean"],["default_http_client","string"]];
  else if(scope==="dns")fields=[["servers","array"],["rules","array"],["final","string"],["strategy","string"],["cache_capacity","number"],["independent_cache","boolean"],["reverse_mapping","boolean"]];
  return fields.map(([key,kind])=>({key,kind}));
}
export function graphTemplates(scope){
  const templates=types=>types.map(type=>({title:type,value:{type,tag:""}}));
  switch(scope){
    case "route.rules":return [{title:"Маршрутизация",value:{action:"route",outbound:""}},{title:"Логическое правило",value:{type:"logical",mode:"and",rules:[],action:"route",outbound:""}},{title:"Блокировка",value:{action:"reject"}}];
    case "dns.rules":return [{title:"DNS-маршрутизация",value:{action:"route",server:""}},{title:"Логическое DNS-правило",value:{type:"logical",mode:"and",rules:[],action:"route",server:""}}];
    case "route.rule_set":return [{title:"Удалённый SRS",value:{type:"remote",tag:"",format:"binary",url:""}},{title:"Локальный набор",value:{type:"local",tag:"",format:"binary",path:""}},{title:"Встроенный набор",value:{type:"inline",tag:"",rules:[]}}];
    case "dns.servers":return templates(["https","tls","udp","tcp","quic","h3","fakeip","local"]);
    case "outbounds":return templates(["selector","urltest","chain","direct","vless","trojan","shadowsocks","hysteria2","tuic","socks","http"]).map(t=>["selector","urltest","chain"].includes(t.value.type)?{...t,value:{...t.value,outbounds:[]}}:t);
    case "endpoints":return templates(["wireguard","openconnect","openvpn","tailscale"]);
    case "inbounds":return templates(["tun","mixed","socks","http"]);
    case "http_clients":return [{title:"HTTP-клиент",value:{tag:""}}];
    default:return scope.endsWith(".rules")?[{title:"Условия",value:{}},{title:"Логическая группа",value:{type:"logical",mode:"and",rules:[]}}]:[];
  }
}
export function graphChoices(field,scope){
  if(field==="action"&&scope.startsWith("route.rules"))return ["route","route-options","reject","hijack-dns","sniff","resolve","bypass"];
  if(field==="action"&&scope.startsWith("dns.rules"))return ["route","route-options","evaluate","respond","predefined","reject"];
  if(field==="mode"&&(scope.startsWith("route.rules")||scope.startsWith("dns.rules")||scope.startsWith("route.rule_set.rules")))return ["and","or"];
  if(field==="format"&&scope==="route.rule_set")return ["source","binary"];
  if(field==="strategy"&&scope.startsWith("dns"))return ["prefer_ipv4","prefer_ipv6","ipv4_only","ipv6_only"];
  return [];
}
export function graphElementKind(scope){return ["port","source_port"].includes(scope.split(".").at(-1))?"number":"string";}
