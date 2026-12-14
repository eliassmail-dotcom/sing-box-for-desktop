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
