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

export function routeSetTags(rule){
  const v=rule?.rule_set;
  return typeof v==="string"?[v]:Array.isArray(v)&&v.every(x=>typeof x==="string")?v:[];
}
export function isSimpleSetRule(rule){
  const tags=routeSetTags(rule);
  return !!rule&&(rule.action??"route")==="route"&&typeof rule.outbound==="string"&&tags.length>0&&new Set(tags).size===tags.length&&Object.keys(rule).every(k=>["type","rule_set","action","outbound"].includes(k))&&(rule.type??"default")==="default";
}
export function isProtectedRouteRule(rule,endpoints){
  if(!rule||(rule.action??"route")!=="route"||typeof rule.outbound!=="string")return true;
  if(endpoints.includes(rule.outbound)||rule.outbound==="tailscale"||["ip_is_private","source_ip_cidr","inbound","protocol"].some(k=>Object.hasOwn(rule,k))||["Direct","Global"].includes(rule.clash_mode))return true;
  const tags=routeSetTags(rule);
  return !tags.length||tags.some(tag=>["corp","tailscale","localdev","bootstrap","private","lan","sso"].some(k=>tag.toLowerCase()===k||tag.toLowerCase().startsWith(k+"-")||tag.toLowerCase().startsWith(k+"_")));
}
export function retargetRule(rules,index,ruleSet,target,available,endpoints){
  const rule=rules[index];
  if(protectedAt(rules,index,endpoints)||!available.includes(target)||endpoints.includes(target)||rule.action==="reject")throw Error("Правило защищено или назначение недоступно");
  if(rule.outbound===target)return rules;
  const changed={...rule,outbound:target},next=[...rules];
  if(ruleSet!==undefined){
    const tags=routeSetTags(rule);
    if(!isSimpleSetRule(rule)||!tags.includes(ruleSet))throw Error("Нельзя разделить составное правило");
    if(tags.length>1){
      next.splice(index,1,{...changed,rule_set:[ruleSet]},{...rule,rule_set:tags.filter(x=>x!==ruleSet)});
      return next;
    }
  }
  next[index]=changed;
  return next;
}

export const editableMatchFields=["domain","domain_suffix","domain_keyword","domain_regex","ip_cidr","source_ip_cidr","port","port_range","protocol","network","rule_set","clash_mode"];
export function systemBoundary(rules){
  const found=rules.flatMap((rule,i)=>object(rule)&&rule.ip_is_private===true&&(rule.action??"route")==="route"&&rule.outbound==="direct"&&Object.keys(rule).every(k=>["ip_is_private","action","outbound","type"].includes(k))?[i]:[]);
  if(found.length!==1)return -1;
  const before=rules.slice(0,found[0]);return before.some(r=>r?.action==="hijack-dns")&&before.some(r=>r?.clash_mode==="Global")?found[0]:-1;
}
export function ordinaryScope(scope,depth=0){
  if(!object(scope)||depth>=16)return false;
  const type=scope.type??"default";
  if(type==="logical")return Object.keys(scope).every(k=>["type","mode","rules","invert"].includes(k))&&["and","or"].includes(scope.mode)&&Array.isArray(scope.rules)&&scope.rules.length>0&&scope.rules.every(x=>ordinaryScope(x,depth+1));
  if(type!=="default"||Object.keys(scope).some(k=>!editableMatchFields.includes(k)&&!["type","invert"].includes(k))||!editableMatchFields.some(k=>own(scope,k)))return false;
  if(editableMatchFields.some(k=>Array.isArray(scope[k])&&scope[k].length===0||typeof scope[k]==="string"&&!scope[k].trim()))return false;
  if(["Direct","Global"].includes(scope.clash_mode)||own(scope,"source_ip_cidr")||own(scope,"protocol"))return false;
  return !routeSetTags(scope).some(tag=>["corp","tailscale","localdev","bootstrap","private","lan","sso"].some(k=>tag.toLowerCase()===k||tag.toLowerCase().startsWith(k+"-")||tag.toLowerCase().startsWith(k+"_")));
}
export function protectedAt(rules,index,endpoints){
  const rule=rules[index];if(!object(rule))return true;
  const boundary=systemBoundary(rules);
  if(boundary<0)return isProtectedRouteRule(rule,endpoints);
  const action=rule.action??"route";
  if(index<=boundary||!["route","reject"].includes(action)||action==="route"&&(typeof rule.outbound!=="string"||endpoints.includes(rule.outbound)||rule.outbound==="tailscale"))return true;
  return !ordinaryScope(Object.fromEntries(Object.entries(rule).filter(([k])=>!["action","outbound"].includes(k))));
}
export function validateOrdinaryRule(rule,available,endpoints){
  if(!object(rule))throw Error("Некорректное правило");
  const action=rule.action??"route",scope=Object.fromEntries(Object.entries(rule).filter(([k])=>!["action","outbound"].includes(k)));
  if(!ordinaryScope(scope)||!["route","reject"].includes(action)|| (action==="reject"?own(rule,"outbound"):typeof rule.outbound!=="string"||!available.includes(rule.outbound)||endpoints.includes(rule.outbound)||rule.outbound==="tailscale"))throw Error("Укажите условие и допустимое действие; системные условия защищены");
  return rule;
}
export function moveRule(rules,index,direction,endpoints){
  const next=index+direction;
  if(Math.abs(direction)!==1||protectedAt(rules,index,endpoints)||protectedAt(rules,next,endpoints))throw Error("Нельзя менять порядок через защищённое правило");
  const out=[...rules];[out[index],out[next]]=[out[next],out[index]];return out;
}

const dnsScope=rule=>Object.fromEntries(Object.entries(rule).filter(([k])=>!["action","server","tag","timeout"].includes(k)));
function supportedDNSScope(scope,depth=0){
  if(!object(scope)||depth>=16)return false;
  if(scope.type==="logical")return Object.keys(scope).every(k=>["type","mode","rules","invert"].includes(k))&&["and","or"].includes(scope.mode)&&Array.isArray(scope.rules)&&scope.rules.length>0&&scope.rules.every(x=>supportedDNSScope(x,depth+1));
  return Object.keys(scope).every(k=>["type","invert","domain","domain_suffix","domain_keyword","domain_regex","rule_set","clash_mode"].includes(k));
}
function referencesDNS(value,tag){
  if(Array.isArray(value))return value.some(x=>referencesDNS(x,tag));
  return object(value)&&(value.match_response===tag||Object.values(value).some(x=>referencesDNS(x,tag)));
}
export function dnsCascades(rules){
  if(!Array.isArray(rules)||!rules.every(object))return [];
  const result=[];let i=0;
  while(i<rules.length){
    const first=rules[i],id=first.tag,timeout=first.timeout;
    if(first.action!=="evaluate"||typeof id!=="string"||!id.startsWith("dns-eval-")||typeof timeout!=="string"||typeof first.server!=="string"){i++;continue;}
    const scope=dnsScope(first);
    if(!supportedDNSScope(scope)){i++;continue;}
    let cursor=i,servers=[],tags=[],valid=true;
    while(cursor+2<rules.length&&rules[cursor].action==="evaluate"){
      const step=rules[cursor],tag=tags.length?id+"-reserve":id;
      if(tags.length>=2||typeof step.server!=="string"||step.tag!==tag||step.timeout!==timeout||!graphEqual(dnsScope(step),scope)){valid=false;break;}
      const responseScope=scope.type==="logical"||scope.invert===true?{}:scope;
      for(const [offset,code] of [[1,"NOERROR"],[2,"NXDOMAIN"]]){
        if(!graphEqual(rules[cursor+offset],{...responseScope,match_response:tag,response_rcode:code,action:"respond"})){valid=false;break;}
      }
      if(!valid)break;
      servers.push(step.server);tags.push(tag);cursor+=3;
    }
    const last=rules[cursor];
    if(!valid||!tags.length||last?.action!=="route"||typeof last.server!=="string"||last.tag!==undefined||last.timeout!==timeout||!graphEqual(dnsScope(last),scope)){i++;continue;}
    servers.push(last.server);
    const indices=Array.from({length:cursor-i+1},(_,j)=>i+j),outside=rules.filter((_,j)=>!indices.includes(j));
    const external=tags.some(tag=>outside.some(x=>x.tag===tag||referencesDNS(x,tag)));
    const locked=["bootstrap","corp","tailscale","localdev"].some(k=>id.toLowerCase().includes(k))||servers.some(x=>["local","corp-dns","corp-dns-dynamic","tailscale-dns"].includes(x));
    result.push({id,indices,scope,servers,timeout,writable:!locked&&!external&&(Object.keys(scope).length>0||cursor===rules.length-1)});
    i=cursor+1;
  }
  return result;
}
export function linkedDNS(rule,rules){
  const scope=Object.fromEntries(Object.entries(rule).filter(([k])=>!["action","outbound"].includes(k)));
  return Object.keys(scope).length?dnsCascades(rules).filter(x=>graphEqual(x.scope,scope)):[];
}
export function replaceDNSCascade(rules,id,servers,timeout,available){
  const found=dnsCascades(rules).filter(x=>x.id===id),b=found[0];
  const fail=()=>{throw Error("Схема защищена, неоднозначна или содержит недопустимые серверы");};
  if(found.length!==1||!b.writable||servers.length<2||servers.length>3||new Set(servers).size!==servers.length||servers.some(x=>!available.includes(x))||!/^[1-9][0-9]*(ms|s|m)$/.test(timeout))fail();
  if(graphEqual(servers,b.servers)&&timeout===b.timeout)return rules;
  const tags=servers.length===3?[id,id+"-reserve"]:[id],outside=rules.filter((_,i)=>!b.indices.includes(i));
  if(tags.some(tag=>outside.some(x=>x.tag===tag||referencesDNS(x,tag))))fail();
  const replacement=[];
  for(let i=0;i<servers.length-1;i++){
    replacement.push({...b.scope,action:"evaluate",server:servers[i],tag:tags[i],timeout});
    for(const code of ["NOERROR","NXDOMAIN"])replacement.push({...(b.scope.type==="logical"||b.scope.invert===true?{}:b.scope),match_response:tags[i],response_rcode:code,action:"respond"});
  }
  replacement.push({...b.scope,action:"route",server:servers.at(-1),timeout});
  const result=[...rules];result.splice(b.indices[0],b.indices.length,...replacement);return result;
}
