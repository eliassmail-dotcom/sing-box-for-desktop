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
  if(isProtectedRouteRule(rule,endpoints)||!available.includes(target)||endpoints.includes(target))throw Error("Правило защищено или назначение недоступно");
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
