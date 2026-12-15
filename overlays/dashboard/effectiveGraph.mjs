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
function ruleReferences(rule){
  if(!object(rule))return [];
  const direct=typeof rule.rule_set==="string"?[rule.rule_set]:Array.isArray(rule.rule_set)?rule.rule_set.filter(v=>typeof v==="string"):[];
  return [...new Set([...direct,...(Array.isArray(rule.rules)?rule.rules.flatMap(ruleReferences):[])])];
}
const serviceMappings=[
  ["Apple",["apple","icloud"],["apple.com","icloud.com","icloud-content.com","apple-dns.net","mzstatic.com","me.com"]],
  ["Telegram",["telegram"],["telegram.org","t.me","telegram.me","telegra.ph","telegram.dog"]],
  ["Gemini",["gemini","googleai"],["gemini.google.com","aistudio.google.com","ai.google.dev","generativelanguage.googleapis.com","makersuite.google.com","notebooklm.google","notebooklm.google.com","bard.google.com"]],
  ["YouTube",["youtube"],["youtube.com","youtu.be","googlevideo.com","ytimg.com","youtubei.googleapis.com"]],
  ["Google",["google"],["google.com","googleapis.com","gstatic.com","googleusercontent.com","google.dev"]],
  ["Tailscale",["tailscale"],["tailscale.com","ts.net"]],
  ["OpenAI",["openai"],["openai.com","chatgpt.com","oaistatic.com","oaiusercontent.com"]],
  ["Россия",["russia","ru"],[]],["LocalDev",["localdev","localdevvpn"],[]]
];
export function serviceTitle(rule){
  if(!object(rule))return null;
  const names=new Set();
  for(const raw of ruleReferences(rule)){
    const tokens=new Set(raw.toLowerCase().split(/[^\p{L}\p{N}]+/u));
    for(const [name,tags] of serviceMappings)if(tags.some(t=>tokens.has(t)))names.add(name);
  }
  const values=(node,key)=>typeof node[key]==="string"?[node[key]]:Array.isArray(node[key])?node[key].filter(v=>typeof v==="string"):[];
  const visit=node=>{
    if(!object(node))return;
    for(const raw of [...values(node,"domain"),...values(node,"domain_suffix")]){
      const host=raw.toLowerCase().replace(/^\.+|\.+$/g,"");
      let best=null, length=0;
      for(const [name,,suffixes] of serviceMappings)for(const suffix of suffixes)if((host===suffix||host.endsWith("."+suffix))&&suffix.length>length){best=name;length=suffix.length;}
      if(best)names.add(best);
    }
    if(Array.isArray(node.rules))node.rules.forEach(visit);
  };
  visit(rule);
  const targets=[rule.outbound,rule.server].filter(v=>typeof v==="string").map(v=>v.toLowerCase());
  if(targets.some(t=>["corporate-vpn","corp-dns-online","corp-dns-dynamic"].includes(t)))names.add("Corp 1");
  if(targets.includes("cd-vpn"))names.add("Corp 2");
  if(targets.some(t=>["tailscale","tailscale-dns"].includes(t)))names.add("Tailscale");
  return names.size?[...names].sort().join(" + "):null;
}
export function linkedDNSIndices(group,rules){
  const tags=new Set(group.ruleSets);
  return rules.flatMap((rule,index)=>ruleReferences(rule).some(t=>tags.has(t))||serviceTitle(rule)===group.title?[index]:[]);
}
export function destinationGroups(rules){
  const groups=new Map();
  for(const [index,value] of rules.entries()){
    const rule=object(value)?value:{};
    const target=typeof rule.outbound==="string"?rule.outbound:typeof rule.action==="string"?rule.action:"route";
    const ruleSets=ruleReferences(rule),service=serviceTitle(rule);
    const id=JSON.stringify(service?["service",target,service]:["raw",target,...[...ruleSets].sort()]);
    if(groups.has(id)){
      const group=groups.get(id);group.indices.push(index);group.ruleSets=[...new Set([...group.ruleSets,...ruleSets])];
    }else groups.set(id,{id,title:service??(ruleSets.length?ruleSets.join(" + "):target),target,indices:[index],ruleSets});
  }
  return [...groups.values()];
}

const conditionFields=[["domain","array"],["domain_suffix","array"],["domain_keyword","array"],["domain_regex","array"],["ip_cidr","array"],["source_ip_cidr","array"],["port","array"],["port_range","array"],["source_port","array"],["source_port_range","array"],["network","array"],["protocol","array"],["rule_set","array"],["inbound","array"],["clash_mode","string"],["ip_version","number"],["ip_is_private","boolean"],["invert","boolean"],["type","string"],["mode","string"],["rules","array"]];
export function graphFields(scope){
  let fields=[];
  if(scope.startsWith("route.rules")||scope.startsWith("dns.rules")||scope.startsWith("route.rule_set.rules")){
    fields=scope==="route.rules"?[["action","string"],["outbound","string"],...conditionFields]:scope==="dns.rules"?[["action","string"],["server","string"],["query_type","array"],["strategy","string"],["disable_cache","boolean"],...conditionFields]:conditionFields;
  }else if(scope==="route.rule_set")fields=[["tag","string"],["type","string"],["format","string"],["url","string"],["path","string"],["http_client","object"],["initial_path","string"],["update_interval","string"],["rules","array"]];
  else if(["outbounds","endpoints","inbounds","dns.servers","http_clients"].includes(scope))fields=[["tag","string"],["type","string"],["server","string"],["server_port","number"],["address","array"],["detour","string"],["domain_resolver","object"],["tls","object"],["transport","object"],["outbounds","array"],["default","string"],["mode","string"],["interval","string"],["url","string"],["tolerance","number"],["jitter_weight","number"],["listen_port","number"],["mtu","number"]];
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
  if(field==="type"&&scope==="route.rule_set")return ["inline","local","remote"];
  if(field==="type"&&scope==="dns.servers")return ["https","tls","udp","tcp","quic","h3","fakeip","local"];
  if(field==="action"&&scope.startsWith("route.rules"))return ["route","route-options","reject","hijack-dns","sniff","resolve","bypass"];
  if(field==="action"&&scope.startsWith("dns.rules"))return ["route","route-options","evaluate","respond","predefined","reject"];
  if(field==="mode"&&(scope.startsWith("route.rules")||scope.startsWith("dns.rules")||scope.startsWith("route.rule_set.rules")))return ["and","or"];
  if(field==="format"&&scope==="route.rule_set")return ["","source","binary"];
  if(field==="strategy"&&scope.startsWith("dns"))return ["prefer_ipv4","prefer_ipv6","ipv4_only","ipv6_only"];
  return [];
}
export function graphElementKind(scope){return ["port","source_port"].includes(scope.split(".").at(-1))?"number":"string";}

export function orderedGraphKeys(object){
  const priority=["tag","type","action","mode","format","url","path","server","server_port","outbound","protocol","network","domain","domain_suffix","domain_keyword","domain_regex","ip_cidr","port","rule_set","rules","update_interval","initial_path","http_client","invert"];
  return [...priority.filter(k=>own(object,k)),...Object.keys(object).filter(k=>!priority.includes(k)).sort()];
}
export function ruleSetChangingType(value,type){
  if(!object(value)||!["inline","local","remote"].includes(type))return value;
  const variants=["url","initial_path","http_client","update_interval","download_detour","path","rules","format"];
  const allowed=type==="remote"?["url","initial_path","http_client","update_interval","download_detour","format"]:type==="local"?["path","format"]:["rules"];
  const next={...value,type};
  for(const key of variants)if(!allowed.includes(key))delete next[key];
  if(type==="remote"&&!own(next,"url"))next.url="";
  if(type==="local"&&!own(next,"path"))next.path="";
  if(type==="inline"&&!own(next,"rules"))next.rules=[];
  return next;
}
export function isProcessingRule(value){return object(value)&&["sniff","hijack-dns","resolve","route-options"].includes(value.action);}
export function graphLabel(key){
  return ({tag:"Название",type:"Тип",action:"Действие",mode:"Выполнение условий / алгоритм",format:"Формат",url:"URL источника",path:"Путь к файлу",initial_path:"Начальный локальный файл",http_client:"HTTP-клиент",update_interval:"Интервал обновления",server:"Сервер",server_port:"Порт сервера",outbound:"Направление",outbounds:"Участники",domain:"Точные домены",domain_suffix:"Домены и поддомены",domain_keyword:"Ключевые слова",domain_regex:"Регулярные выражения",ip_cidr:"IP-адреса и подсети",port:"Порт назначения",protocol:"Прикладной протокол",network:"Сетевой протокол",rule_set:"Наборы правил",rules:"Условия",invert:"Инвертировать",jitter_weight:"Вес вариативности задержки",final:"Остальной трафик"})[key]??key;
}
export function graphChoiceLabel(field,value){
  if(field==="type")return ({inline:"Встроенный",local:"Локальный файл",remote:"Удалённый источник"})[value]??value;
  if(field==="format")return ({"":"Автоматически",source:"JSON",binary:"SRS (бинарный)"})[value]??value;
  if(field==="mode")return ({and:"Все условия (И)",or:"Любое условие (ИЛИ)"})[value]??value;
  if(field==="action")return ({sniff:"Распознавание протокола","hijack-dns":"Перехват DNS",resolve:"Разрешение домена",route:"Маршрутизация",reject:"Блокировка","route-options":"Параметры обработки"})[value]??value;
  return value;
}
