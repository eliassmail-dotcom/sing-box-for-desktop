// CS3 document compiler. Pure, portable, no legacy generator, I/O or service presets.
const fail = code => { throw new Error('CS3_'+code); };
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const own = (v,k) => Object.prototype.hasOwnProperty.call(v,k);
const forbidden = new Set(['__proto__','constructor','prototype']);
const id = v => typeof v === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(v);
function copy(v, depth=0, budget={n:0}) {
  if (++budget.n>300000 || depth>64) fail('SIZE');
  if(v===null || typeof v==='boolean' || typeof v==='string' || typeof v==='number'&&Number.isFinite(v)) return v;
  if(Array.isArray(v)) return v.map(x=>copy(x,depth+1,budget));
  if(!object(v) || ![Object.prototype,null].includes(Object.getPrototypeOf(v))) fail('VALUE');
  return Object.fromEntries(Object.entries(v).map(([k,x])=>{
    if(forbidden.has(k)) fail('KEY');
    return [k,copy(x,depth+1,budget)];
  }));
}
export function emptyDocument() {
  return {version:3,sources:[],bindings:[],graph:{inbounds:[],outbounds:[],endpoints:[],dns:{servers:[],rules:[]},route:{rules:[],rule_set:[]}}};
}
export function importGraph(graph) {
  if(!object(graph)) fail('GRAPH');
  return {...emptyDocument(),graph:copy(graph)};
}
function marker(v) {
  return object(v) && own(v,'$cs3Binding');
}
function match(row, conditions) {
  return conditions.every(c=>{
    if(!object(c)||!['name','country','protocol','transport','security','labels','id'].includes(c.field)||
       !['equals','contains','notContains','notEquals'].includes(c.op)||typeof c.value!=='string'||!c.value.length) fail('CONDITION');
    const values=Array.isArray(row[c.field])?row[c.field]:[row[c.field]];
    const needle=c.value.toLowerCase();
    const positive=values.some(x=>typeof x==='string'&&(c.op==='equals'||c.op==='notEquals'?x.toLowerCase()===needle:x.toLowerCase().includes(needle)));
    return c.op==='notContains'||c.op==='notEquals'?!positive:positive;
  });
}
function validateConditions(conditions) {
  // Validate even when a catalog is empty.
  for(const c of conditions) match({},[c]);
}
export function compileDocument(document, snapshots={}) {
  const d=copy(document);
  if(!object(snapshots))fail('SNAPSHOTS');
  if(d.version!==3||!object(d.graph)||!Array.isArray(d.sources)||!Array.isArray(d.bindings)||d.sources.length>64||d.bindings.length>256) fail('DOCUMENT');
  const sources=new Set();
  for(const s of d.sources){
    if(!object(s)||!id(s.id)||sources.has(s.id)) fail('SOURCE');
    sources.add(s.id);
  }
  const resolved=new Map(), sourceRows=new Map();
  for(const b of d.bindings){
    if(!object(b)||!id(b.id)||resolved.has(b.id)||!sources.has(b.sourceId)||
       typeof b.tagPrefix!=='string'||b.tagPrefix.length>120||!Array.isArray(b.where)||b.where.length>32||
       !object(b.set??{})||own(b.set??{},'tag')||b.required!==undefined&&typeof b.required!=='boolean') fail('BINDING');
    validateConditions(b.where);
    if(!sourceRows.has(b.sourceId)){
      if(!own(snapshots,b.sourceId)||!Array.isArray(snapshots[b.sourceId])||snapshots[b.sourceId].length>4096) fail('SNAPSHOT');
      const rows=copy(snapshots[b.sourceId]), seen=new Set();
      for(const row of rows){
        if(!object(row)||!id(row.id)||seen.has(row.id)||!object(row.node)||typeof row.node.type!=='string') fail('ROW');
        seen.add(row.id);
      }
      sourceRows.set(b.sourceId,rows);
    }
    const selected=sourceRows.get(b.sourceId).filter(row=>match(row,b.where));
    if(b.required===true&&!selected.length) fail('EMPTY_BINDING');
    const nodes=selected.map(row=>({...row.node,...copy(b.set??{}),tag:b.tagPrefix+row.id}));
    resolved.set(b.id,{nodes,tags:nodes.map(n=>n.tag),domains:[...new Set(nodes.map(n=>n.server).filter(s=>typeof s==='string'&&s.length>0&&/[a-z]/i.test(s)&&!s.includes(':')))]});
  }
  const expansionBudget={n:0};
  function expand(v) {
    if(++expansionBudget.n>300000)fail('EXPANSION_SIZE');
    if(Array.isArray(v)){
      const out=[];
      for(const x of v){
        if(marker(x)){
          if(Object.keys(x).length!==2||!['nodes','tags','domains'].includes(x.emit)||!resolved.has(x.$cs3Binding)) fail('MARKER');
          out.push(...copy(resolved.get(x.$cs3Binding)[x.emit],0,expansionBudget));
        } else out.push(expand(x));
        if(out.length>8192) fail('EXPANSION_SIZE');
      }
      return out;
    }
    if(marker(v)) fail('MARKER_POSITION');
    if(object(v)) return Object.fromEntries(Object.entries(v).map(([k,x])=>[k,expand(x)]));
    return v;
  }
  const graph=expand(d.graph);
  // Only common references are checked here. Final validation belongs to the actual platform core.
  const list=(v)=>{if(v===undefined)return [];if(!Array.isArray(v))fail('LIST');return v;};
  const tags=(values)=>{const m=new Map();for(const n of values){if(!object(n)||typeof n.tag!=='string'||!n.tag||m.has(n.tag))fail('TAG');m.set(n.tag,n);}return m;};
  const outs=tags([...list(graph.outbounds),...list(graph.endpoints)]);
  const dns=tags(list(graph.dns?.servers));
  const sets=tags(list(graph.route?.rule_set));
  const edges=new Map();
  const ref=(m,key,ns)=>{if(typeof key!=='string'||!m.has(key))fail('REFERENCE');return ns+key;};
  const resolver=n=>typeof n.domain_resolver==='string'?n.domain_resolver:n.domain_resolver?.server;
  for(const [tag,n] of outs){
    const e=[];
    if(['selector','urltest'].includes(n.type)){
      if(!Array.isArray(n.outbounds)||!n.outbounds.length||new Set(n.outbounds).size!==n.outbounds.length) fail('GROUP');
      e.push(...n.outbounds.map(x=>ref(outs,x,'out:')));
      if(n.default!==undefined&&!n.outbounds.includes(n.default))fail('DEFAULT_MEMBER');
    }
    if(n.detour)e.push(ref(outs,n.detour,'out:'));
    if(resolver(n))e.push(ref(dns,resolver(n),'dns:'));
    edges.set('out:'+tag,e);
  }
  for(const [tag,n] of dns){
    const e=[];
    if(n.type==='group'){
      if(!Array.isArray(n.servers)||!n.servers.length||new Set(n.servers).size!==n.servers.length)fail('DNS_GROUP');
      e.push(...n.servers.map(x=>ref(dns,x,'dns:')));
    }
    if(n.detour)e.push(ref(outs,n.detour,'out:'));
    if(resolver(n))e.push(ref(dns,resolver(n),'dns:'));
    edges.set('dns:'+tag,e);
  }
  const active=new Set(),done=new Set();
  function visit(key){if(active.has(key))fail('CYCLE');if(done.has(key))return;active.add(key);for(const n of edges.get(key)??[])visit(n);active.delete(key);done.add(key);}
  for(const key of edges.keys())visit(key);
  function checkRules(rules,layer){
    for(const r of list(rules)){
      if(!object(r))fail('RULE');
      if(r.type==='logical')checkRules(r.rules,layer);
      if(r.rule_set!==undefined)for(const s of typeof r.rule_set==='string'?[r.rule_set]:list(r.rule_set))ref(sets,s,'set:');
      if(layer==='route'&&r.outbound)ref(outs,r.outbound,'out:');
      if(layer==='dns'&&r.server)ref(dns,r.server,'dns:');
    }
  }
  checkRules(graph.route?.rules,'route');checkRules(graph.dns?.rules,'dns');
  if(graph.route?.final)ref(outs,graph.route.final,'out:');
  if(graph.dns?.final)ref(dns,graph.dns.final,'dns:');
  if(graph.route?.default_domain_resolver){const r=graph.route.default_domain_resolver;ref(dns,typeof r==='string'?r:r.server,'dns:');}
  return graph;
}
// A refresh/commit caller receives a candidate only after core validation. No writes or fallback to a hidden graph.
export async function prepareCandidate(document,snapshots,validateCore) {
  if(typeof validateCore!=='function')fail('CORE_VALIDATOR');
  const acceptedDocument=copy(document);
  const candidate=compileDocument(acceptedDocument,snapshots);
  const json=JSON.stringify(candidate,null,2)+'\n';
  if(await validateCore(json)!==true)fail('CORE_REJECTED');
  return {document:acceptedDocument,json};
}
