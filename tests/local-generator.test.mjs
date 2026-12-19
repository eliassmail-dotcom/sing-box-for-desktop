import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {compilerSource,appleCompilerCommit,appleCompilerBlob} from "../src/main/localGeneratorBundle.mjs";
import {compileLocalProfile,generateLocalProfile,normalizeRecipe,fetchSource,sourceHeaders,MAX_SOURCE_BYTES,reconcileOverrides} from "../src/main/localGeneratorCompiler.mjs";
const uuid="11111111-1111-4111-8111-111111111111";
const node=(tag,server)=>({type:"vless",tag,server,server_port:443,uuid,tls:{enabled:true,server_name:server}});
const raw=JSON.stringify({outbounds:[node("Gemini Base","base.example.net"),node("Gemini second","second.example.net"),node("Белый список exit","white.example.net"),node("Россия transport","ru.example.net"),node("Россия transport 2","ru2.example.net")]});
const variables={EXCLUDED_NODE_NAME_PARTS:"Россия",WHITELIST_NODE_NAME_PARTS:"белый",RUSSIA_CHAIN_NODE_NAME_PARTS:"Россия",GEMINI_NODES:"Gemini",CORP_DNS_DYNAMIC:"true"};
const make=(query={},policy={})=>({sourceKind:"paste",source:raw,variables,query,policy});
function reference(raw,recipe,mode="generate"){
  const c=vm.createContext({URL,URLSearchParams,TextEncoder,TextDecoder,atob,structuredClone});
  vm.runInContext(compilerSource,c);
  const result=JSON.parse(c.__localYcGenerator(JSON.stringify({raw,env:recipe.variables,query:recipe.query,policy:recipe.policy,mode})));
  if(typeof result.json==="string"){const graph=JSON.parse(result.json);graph.route.auto_detect_interface=true;for(const inbound of graph.inbounds??[])if(inbound.type==="tun")delete inbound.strict_route;result.json=JSON.stringify(graph,null,2)+"\n";}
  return result;
}
test("exact Apple Config Studio 2.0 compiler pin",()=>{
  assert.equal(appleCompilerCommit,"9c303147145f78d777ea3d17edb6fbe482e1a1e1");
  if(process.env.APPLE_COMPILER_PATH){
    const swift=readFileSync(process.env.APPLE_COMPILER_PATH,"utf8").replace(/\r\n/g,"\n");
    const bytes=Buffer.from(swift,"utf8");
    assert.equal(createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex"),appleCompilerBlob);
    assert.equal(compilerSource,swift.split('###"""')[1].split('"""###')[0]);
  }
});
test("Windows compiler parity and graph",()=>{
  for(const query of [{},{white:"false"},{ruchain:"true",white:"true"},{gmode:"true",gemini_dns:"true"},{ip_race:"true"},{direct_frag:"true",sniff_guard:"true"},{fallback:"true",dedup:"true"},{tail:"true",tail_vpn:"true"},{corp:"true"},{corp_demo:"true"},{corp:"true",corp_demo:"true",tail:"true",tail_vpn:"true"},{finalmask:"extended"},{diag_log:"true",diag_timeout:"6"}]){
    const recipe=normalizeRecipe(make(query));
    const actual=compileLocalProfile(raw,recipe);
    assert.deepEqual(actual,reference(raw,recipe),JSON.stringify(query));
    assert.equal(actual.ok,true);
    const graph=JSON.parse(actual.json);
    assert.ok(graph.outbounds.length>0);
    assert.deepEqual(graph.route.rules[1],{type:'logical',mode:'or',rules:[{protocol:'dns'},{port:53}],action:'hijack-dns'});
    assert.deepEqual(graph.route.rules[0],{action:'sniff'});
    assert.equal(graph.route?.auto_detect_interface,true);
    assert.ok(graph.inbounds.some(inbound=>inbound.type==="tun"));
    assert.ok(graph.inbounds.filter(inbound=>inbound.type==="tun").every(inbound=>!Object.hasOwn(inbound,"strict_route")));
  }
});
test("preview and inspect use identical classification policy",()=>{
  const recipe=normalizeRecipe(make({}, {criteria:{},filters:[],overrides:{}}));
  for(const mode of ["preview","inspect"])assert.deepEqual(compileLocalProfile(raw,recipe,mode),reference(raw,recipe,mode));
});
test("Claude preset cmode parity, graph and fail-closed",()=>{
  const variablesClaude={...variables,CLAUDE_NODES:"Gemini"};
  const makeClaude=(query={})=>({sourceKind:"paste",source:raw,variables:variablesClaude,query,policy:{}});
  for(const query of [{cmode:"true"},{cmode:"true",ruchain:"true"},{gmode:"true",cmode:"true"}]){
    const recipe=normalizeRecipe(makeClaude(query));
    const actual=compileLocalProfile(raw,recipe);
    assert.deepEqual(actual,reference(raw,recipe),JSON.stringify(query));
    assert.equal(actual.ok,true,JSON.stringify(query));
  }
  const graph=JSON.parse(compileLocalProfile(raw,normalizeRecipe(makeClaude({cmode:"true"}))).json);
  const claude=graph.outbounds.find(o=>o.tag==="Claude");
  assert.ok(claude&&claude.type==="selector"&&claude.default==="Claude • Авто");
  assert.ok(graph.outbounds.some(o=>o.tag==="Claude R 🔗 Gemini Base"&&o.detour==="Россия • Мост"));
  assert.ok(graph.outbounds.some(o=>o.tag==="Claude S 🔗 Gemini Base"&&o.detour==="Стратегия"));
  assert.ok(graph.route.rules.some(r=>r.domain_suffix?.includes("claude.ai")&&r.outbound==="Claude"));
  assert.ok(graph.route.rule_set.some(s=>s.tag==="anthropic-domains"));
  assert.equal(graph.experimental.clash_api.default_mode,"Rule");
  const bad=normalizeRecipe({...makeClaude({cmode:"true"}),variables:{...variablesClaude,CLAUDE_NODES:"Франция"}});
  assert.throws(()=>compileLocalProfile(raw,bad),/NO_CLAUDE_NODES_MATCHED/);
  const empty=normalizeRecipe({...makeClaude({cmode:"true"}),variables:{...variablesClaude,CLAUDE_NODES:""}});
  assert.throws(()=>compileLocalProfile(raw,empty),/CLAUDE_NODES_NOT_CONFIGURED/);
});
test("local platform, no cloud URL, no downgrade",async()=>{
  assert.equal(normalizeRecipe(make({platform:"ios",localdev:"true"})).query.platform,"windows");
  assert.equal(normalizeRecipe(make({localdev:"true"})).query.localdev,undefined);
  assert.throws(()=>normalizeRecipe({...make(),sourceKind:"url",source:"https://functions.yandexcloud.net/a"}),/CLOUD_GENERATOR/);
  await assert.rejects(fetchSource("https://example.net/sub",{},async()=>new Response(null,{status:302,headers:{location:"http://example.net/"}})),/INVALID_SOURCE_URL/);
  await assert.rejects(fetchSource("https://example.net/sub",{},async()=>new Response("x".repeat(MAX_SOURCE_BYTES+1))),/INVALID_SOURCE_SIZE/);
});
test("fresh source fallback and source-independent recipes",async()=>{
  const seen=[];
  const recipe={...make(),sourceKind:"url",source:"https://example.net/sub"};
  const result=await generateLocalProfile(recipe,{fetcher:async(url,init)=>{seen.push([url.href,init.headers["User-Agent"]]);return seen.length===1?new Response("",{status:503}):new Response(raw);}});
  assert.equal(result.origin,"legacy");
  assert.deepEqual(seen,[["https://example.net/sub","Happ/6.4.0"],["https://example.net/sub","sing-box-LX"]]);
  assert.equal(sourceHeaders("happ",variables)["X-Device-Os"],"Windows");
  assert.equal((await generateLocalProfile(recipe,{snapshot:raw,fetcher:async()=>{throw Error("unexpected fetch")}})).origin,"snapshot");
  await assert.rejects(generateLocalProfile(recipe,{fetcher:async()=>{throw Error("private URL")}}),/SOURCE_NETWORK_FAILED/);
});

test("manual node assignments survive unambiguous subscription rotation and reappearance",()=>{
  const old={id:"old",fingerprint:"a",providerIdentity:"stable",occurrenceMatch:"one",protocol:"vless"};
  const rotated={...old,id:"new",fingerprint:"b"};
  const policy={criteria:{},filters:[],overrides:{old:{enabled:false,gemini:true}}};
  const moved=reconcileOverrides([old],[rotated],policy);
  assert.deepEqual({...moved.policy.overrides},{new:{enabled:false,gemini:true}});
  const removed=reconcileOverrides([old],[],policy);
  assert.equal(Object.keys(removed.policy.overrides).length,0);
  assert.ok(removed.archivedOverrides.old);
  const restored=reconcileOverrides([],[rotated],removed.policy,removed.archivedOverrides);
  assert.deepEqual({...restored.policy.overrides},{new:{enabled:false,gemini:true}});
  assert.throws(()=>reconcileOverrides([old],[rotated,{...rotated,id:"other"}],policy),/IDENTITY_AMBIGUOUS/);
  assert.throws(()=>reconcileOverrides([],[],policy),/OVERRIDE_SOURCE_CHANGED/);
});
test("source inspection has VLESS rows and no forced graph commit",async()=>{
  const result=await generateLocalProfile(make(),{mode:"inspect"});
  assert.ok(result.result.catalog.some(row=>row.protocol==="vless"));
});

import { createOperationQueue } from "../src/main/profileOperationQueue.mjs";
test("service operations serialize and recover after failure", async()=>{
  const enqueue=createOperationQueue(), order=[];
  let release; const gate=new Promise(resolve=>{release=resolve;});
  const first=enqueue(async()=>{order.push("refresh");await gate;order.push("rollback");throw Error("apply failed");});
  const rejected=assert.rejects(first,/apply failed/);
  const second=enqueue(async()=>{order.push("stop");return 2;});
  await Promise.resolve();assert.deepEqual(order,["refresh"]);
  release();await rejected;assert.equal(await second,2);assert.deepEqual(order,["refresh","rollback","stop"]);
});

test("Config Studio policies survive desktop recipe and override reconciliation",()=>{
  const policy={criteria:{},filters:[],overrides:{},services:[{id:"p1",title:"Example",enabled:true,conditionKind:"domain_suffix",values:["example.org"],outbound:"direct",reject:false,dnsServers:[]}],addressGroups:[],topology:{version:1,groups:[],strategies:[],chains:[]},presetSelections:[{id:"google-gemini",enabled:true,dnsEnabled:true}],resources:{version:1,dnsServers:[],dnsSchemes:[],ruleSets:[]}};
  const recipe=normalizeRecipe(make({},policy));
  const actual=compileLocalProfile(raw,recipe);
  assert.deepEqual(actual,reference(raw,recipe));
  const graph=JSON.parse(actual.json);
  assert.ok(graph.route.rules.some(rule=>rule.outbound==="direct"&&rule.domain_suffix?.includes("example.org")));
  const reconciled=reconcileOverrides([],[],recipe.policy);
  for(const key of ["services","addressGroups","topology","presetSelections","resources"])assert.deepEqual(reconciled.policy[key],policy[key]);
});

test("B101 compound fallback aliases are named by explicit provider pair",()=>{
  const leaf=(tag,host)=>({tag,protocol:"vless",settings:{vnext:[{address:host,port:443,users:[{id:uuid,encryption:"none"}]}]},streamSettings:{network:"tcp",security:"tls",tlsSettings:{serverName:"primary.example.net"}}});
  const composite=JSON.stringify([{remarks:"Country",outbounds:[leaf("proxy","primary.example.net"),leaf("fb_-2","backup.example.net"),{tag:"direct",protocol:"freedom"}],routing:{balancers:[{tag:"main_balancer",selector:["proxy"],fallbackTag:"fb_-2",strategy:{type:"leastLoad",settings:{maxRTT:"2s",expected:1,baselines:["1s"]}}}],rules:[{type:"field",network:"tcp,udp",balancerTag:"main_balancer"}]}}]);
  const recipe=normalizeRecipe({...make({fallback:"true",dedup:"true"}),source:composite});
  const result=compileLocalProfile(composite,recipe);
  assert.deepEqual(result,reference(composite,recipe));
  const graph=JSON.parse(result.json);
  assert.ok(graph.outbounds.some(n=>n.server==="primary.example.net"));
  assert.ok(graph.outbounds.some(n=>n.server==="backup.example.net"));
  assert.ok(!graph.outbounds.some(n=>/^fb[_ -]*\d/i.test(n.tag)));
  assert.equal(graph.route.auto_detect_interface,true);
});

test("B106 ordinary transaction preserves exact source and restores live graph on failure", async()=>{
  const {replaceAcceptedProfile}=await import("../src/main/profileOperationQueue.mjs");
  const old='{"outbounds":[{"tag":"a","detour":"b","unknown":{"n":null,"off":false,"zero":0}}],"route":{"rules":[{"a":1},{"a":2}]}}';
  const next=old.replace('"tag":"a"','"tag":"c"');
  let file=old, live=old, commits=0;
  const ops={read:async()=>file,expected:old,live:true,validate:async()=>{},write:async v=>{file=v},remove:async()=>{file=null},apply:async v=>{live=v;if(v===next)throw Error("failed start")},commit:()=>{commits++}};
  await assert.rejects(replaceAcceptedProfile(next,ops),/PROFILE_APPLY_FAILED_PREVIOUS_RESTORED/);
  assert.equal(file,old); assert.equal(live,old); assert.equal(commits,0);
  await assert.rejects(replaceAcceptedProfile(next,{...ops,expected:"stale"}),/PROFILE_REVISION_CHANGED/);
  await assert.rejects(replaceAcceptedProfile(next,{...ops,validate:async()=>{throw Error("invalid graph")}}),/invalid graph/);
  assert.equal(file,old);assert.equal(commits,0);
  await replaceAcceptedProfile(old,ops); assert.equal(file,old);assert.equal(commits,1);
  await assert.rejects(replaceAcceptedProfile(next,{...ops,apply:async v=>{live=v},commit:()=>{throw Error("database failure")}}),/PROFILE_APPLY_FAILED_PREVIOUS_RESTORED/);
  assert.equal(file,old);assert.equal(live,old);
});
test("B106 batch refresh is sequential, deduplicated and failure isolated", async()=>{
  const {refreshProfilesSequentially}=await import("../src/main/profileOperationQueue.mjs");
  let active=0, maximum=0, visited=[];
  const results=await refreshProfilesSequentially(["a","b","a","c"],async id=>{
    active++;maximum=Math.max(active,maximum);visited.push(id);
    await Promise.resolve();active--;if(id==="b")throw Error("failed");
  });
  assert.equal(maximum,1);assert.deepEqual(visited,["a","b","c"]);
  assert.deepEqual(results,[{id:"a",ok:true},{id:"b",ok:false},{id:"c",ok:true}]);
});

test("B107 bounded refresh keeps generated work exclusive and failure isolated", async()=>{
  const {refreshProfilesBatched}=await import("../src/main/profileOperationQueue.mjs");
  let active=0, maximum=0;
  const visited=[];
  const results=await refreshProfilesBatched(["a","b","a","c","d","local","e"],async (id,parallel)=>{
    if(id==="local") { assert.equal(active,0); assert.equal(parallel,false); }
    else assert.equal(parallel,true);
    active++; maximum=Math.max(active,maximum); visited.push(id);
    await new Promise(resolve=>setImmediate(resolve));
    active--;
    if(id==="b") throw Error("failed");
  },id=>id!=="local");
  assert.equal(maximum,3);
  assert.deepEqual(visited,["a","b","c","d","local","e"]);
  assert.deepEqual(results,[{id:"a",ok:true},{id:"b",ok:false},{id:"c",ok:true},{id:"d",ok:true},{id:"local",ok:true},{id:"e",ok:true}]);
});

test("destination-first graph projection preserves original rules and linked SRS",async()=>{
  const {destinationGroups}=await import("../overlays/dashboard/effectiveGraph.mjs");
  const rules=[
    {action:"sniff"},
    {rule_set:"Apple",outbound:"VPN"},
    {type:"logical",mode:"and",rules:[{rule_set:["Gemini","Google"]},{rule_set:"Gemini"}],outbound:"Gemini Chain"},
    {rule_set:["Apple"],outbound:"VPN"},
    {rule_set:"Telegram",outbound:"VPN"},
    {rule_set:"Apple",outbound:"direct"},
  ];
  const original=JSON.stringify(rules),groups=destinationGroups(rules);
  assert.deepEqual(groups.map(g=>g.indices),[[0],[1,3],[2],[4],[5]]);
  assert.deepEqual(groups[2].ruleSets,["Gemini","Google"]);
  assert.equal(groups[2].target,"Gemini Chain");
  assert.deepEqual(groups.flatMap(g=>g.indices).sort((a,b)=>a-b),rules.map((_,i)=>i));
  assert.notEqual(groups[1].id,groups[4].id);
  assert.equal(JSON.stringify(rules),original);
});

test("typed Config Studio creation does not invent routes or DNS destinations",async()=>{
  const {graphFields,graphTemplates,graphChoices,graphElementKind}=await import("../overlays/dashboard/effectiveGraph.mjs");
  const fields=Object.fromEntries(graphFields("route.rules").map(f=>[f.key,f.kind]));
  assert.equal(fields.domain,"array");assert.equal(fields.ip_cidr,"array");assert.equal(fields.port,"array");assert.equal(fields.invert,"boolean");
  assert.equal(graphTemplates("route.rules")[0].value.outbound,"");
  assert.equal(graphTemplates("dns.rules")[0].value.server,"");
  assert.equal(graphTemplates("route.rule_set")[0].value.format,"binary");
  assert.ok(graphChoices("action","route.rules").includes("hijack-dns"));
  assert.ok(!graphChoices("action","dns.rules").includes("hijack-dns"));
  assert.equal(graphElementKind("route.rules.port"),"number");
});

test("service projection links actual domain/SRS and DNS rules without modifying routing",async()=>{
  const {destinationGroups,linkedDNSIndices,serviceTitle,graphFields}=await import("../overlays/dashboard/effectiveGraph.mjs");
  const route=[{domain_suffix:["apple.com"],outbound:"VPN"},{rule_set:["apple-domains"],outbound:"VPN"},{domain:["gemini.google.com"],outbound:"VPN"},{domain:["not-apple.com"],outbound:"VPN"}];
  const original=JSON.stringify(route),groups=destinationGroups(route);
  assert.deepEqual(groups.map(g=>g.indices),[[0,1],[2],[3]]);
  assert.deepEqual(groups.map(g=>g.title),["Apple","Gemini","VPN"]);
  assert.deepEqual(groups[0].ruleSets,["apple-domains"]);
  assert.deepEqual(linkedDNSIndices(groups[0],[{rule_set:"apple-domains",server:"dns-1"},{domain_suffix:["telegram.org"],server:"dns-2"},{domain:["icloud.com"],server:"dns-3"}]),[0,2]);
  assert.equal(serviceTitle({domain:["not-apple.com"]}),null);
  assert.equal(JSON.stringify(route),original);
  assert.ok(graphFields("outbounds").some(f=>f.key==="jitter_weight"&&f.kind==="number"));
});

test("B113 rule-set source type is a choice and conversion preserves unknown fields",async()=>{
 const {graphChoices,ruleSetChangingType,orderedGraphKeys,isProcessingRule}=await import("../overlays/dashboard/effectiveGraph.mjs");
 assert.deepEqual(graphChoices("type","route.rule_set"),["inline","local","remote"]);
 const old={tag:"Apple",type:"local",path:"/tmp/apple.srs",format:"binary",future_option:true};
 const next=ruleSetChangingType(old,"remote");
 assert.deepEqual(next,{tag:"Apple",type:"remote",format:"binary",url:"",future_option:true});
 assert.deepEqual(orderedGraphKeys(next).slice(0,3),["tag","type","format"]);
 assert.equal(old.path,"/tmp/apple.srs");
 assert.ok(isProcessingRule({action:"hijack-dns"}));
 assert.ok(!isProcessingRule({action:"route",outbound:"VPN"}));
});
