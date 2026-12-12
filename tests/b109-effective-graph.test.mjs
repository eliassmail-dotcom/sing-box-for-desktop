import assert from "node:assert/strict";
import test from "node:test";
import {compileLocalProfile} from "../src/main/localGeneratorCompiler.mjs";
import {makeGraphEdits,graphEqual,retargetRule,isProtectedRouteRule,systemBoundary,protectedAt,validateOrdinaryRule,moveRule,dnsCascades,linkedDNS,replaceDNSCascade} from "../overlays/dashboard/effectiveGraph.mjs";
const node=(tag,server)=>({type:"vless",tag,server,server_port:443,uuid:"11111111-1111-4111-8111-111111111111",tls:{enabled:true,server_name:server}});
const nodes=[node("Gemini Base","base.example.org"),node("Gemini other","other.example.org"),node("Белый список","white.example.org"),node("Россия transport","ru.example.org")];
const raw=JSON.stringify(nodes),recipe={sourceKind:"paste",source:raw,variables:{EXCLUDED_NODE_NAME_PARTS:"Россия",WHITELIST_NODE_NAME_PARTS:"белый",RUSSIA_CHAIN_NODE_NAME_PARTS:"Россия",GEMINI_NODES:"Gemini",CORP_DNS_DYNAMIC:"true"},query:{platform:"windows",gmode:"true",gemini_dns:"true",ruchain:"true",corp:"true",corp_demo:"true",tail:"true"},policy:{}};
const base=compileLocalProfile(raw,recipe),graph=JSON.parse(base.json);
test("B109 actual graph contains all existing SRS and no-op revision has no edits",()=>{
  for(const tag of ["apple-domains","telegram-domains","telegram-ip","google-domains","google-ip","youtube-domains"])assert.ok(graph.route.rule_set.some(x=>x.tag===tag),tag);
  assert.deepEqual(makeGraphEdits(graph,structuredClone(graph)),[]);
  assert.equal(compileLocalProfile(raw,{...recipe,policy:{graphEdits:[]}}).json,base.json);
});
test("B109 editing an existing URL produces one sparse revision; all untouched fields preserved",()=>{
  const desired=structuredClone(graph);desired.route.rule_set.find(x=>x.tag==="apple-domains").url="https://example.org/apple.srs";
  const edits=makeGraphEdits(graph,desired);assert.equal(edits.length,1);
  const compiled=compileLocalProfile(raw,{...recipe,policy:{graphEdits:edits}});
  assert.ok(graphEqual(JSON.parse(compiled.json),desired));assert.equal(compiled.baselineJSON,base.json);
  const refreshed=compileLocalProfile(JSON.stringify([...nodes,node("Gemini Fresh","fresh.example.org")]),{...recipe,policy:{graphEdits:edits}});
  const next=JSON.parse(refreshed.json);assert.equal(next.route.rule_set.find(x=>x.tag==="apple-domains").url,"https://example.org/apple.srs");assert.ok(next.outbounds.some(x=>x.server==="fresh.example.org"));
});
test("B109 changes to untagged rule order and local conditions round trip exactly",()=>{
  const desired=structuredClone(graph);
  desired.route.rules.splice(desired.route.rules.length-1,0,{domain:["example.org"],ip_cidr:["192.0.2.0/24"],port:[443],action:"route",outbound:"direct"});
  const edits=makeGraphEdits(graph,desired),next=compileLocalProfile(raw,{...recipe,policy:{graphEdits:edits}});
  assert.ok(graphEqual(JSON.parse(next.json),desired));
});
test("B109 mismatched prior revision is rejected, not silently overridden",()=>{
  const desired=structuredClone(graph);desired.route.rule_set.find(x=>x.tag==="apple-domains").url="https://example.org/apple.srs";
  const edits=makeGraphEdits(graph,desired);edits[0].expected=JSON.stringify("https://conflict.invalid");
  assert.throws(()=>compileLocalProfile(raw,{...recipe,policy:{graphEdits:edits}}),/CS2_EFFECTIVE_GRAPH_CONFLICT/);
});

test("compact routing splits a simple OR list without duplicating or moving unrelated rules",()=>{
  const rules=[{action:"sniff"},{rule_set:["a","b"],action:"route",outbound:"proxy"},{rule_set:"c",outbound:"direct"}];
  const next=retargetRule(rules,1,"b","direct",["proxy","direct"],[]);
  assert.deepEqual(next,[rules[0],{rule_set:["b"],action:"route",outbound:"direct"},{rule_set:["a"],action:"route",outbound:"proxy"},rules[2]]);
  assert.equal(isProtectedRouteRule(rules[0],[]),true);
  assert.throws(()=>retargetRule(rules,0,undefined,"direct",["direct"],[]));
  assert.throws(()=>retargetRule([{...rules[1],domain:["x"]}],0,"b","direct",["direct"],[]));
});

test("ordinary domains and logical conditions after protected system boundary",()=>{
  const rules=[{action:"sniff"},{action:"hijack-dns"},{clash_mode:"Global",action:"route",outbound:"proxy"},{ip_is_private:true,action:"route",outbound:"direct"},
    {type:"logical",mode:"and",rules:[{domain_suffix:["example.org"]},{port:[443],invert:true}],action:"route",outbound:"proxy"},
    {domain:["example.net"],action:"reject"}];
  assert.equal(systemBoundary(rules),3);
  assert.equal(protectedAt(rules,3,[]),true);
  assert.equal(protectedAt(rules,4,[]),false);
  assert.equal(protectedAt(rules,5,[]),false);
  assert.deepEqual(validateOrdinaryRule(rules[4],["proxy"],[]),rules[4]);
  assert.throws(()=>validateOrdinaryRule({domain:[],action:"route",outbound:"proxy"},["proxy"],[]));
  assert.throws(()=>moveRule(rules,4,-1,[]));
  assert.deepEqual(moveRule(rules,4,1,[]),[...rules.slice(0,4),rules[5],rules[4]]);
});

test("real generated DNS cascade can change order and reserve levels without touching other rules",()=>{
  const rules=graph.dns.rules;
  const bindings=dnsCascades(rules),apple=bindings.find(x=>x.id==="dns-eval-apple-direct");
  assert.ok(apple?.writable);
  assert.ok(bindings.some(x=>x.id==="dns-eval-default-proxy"&&x.writable));
  assert.ok(bindings.some(x=>x.id==="dns-eval-bootstrap"&&!x.writable));
  const route=graph.route.rules.find(x=>graphEqual(x.rule_set,["apple-domains"]));
  assert.equal(linkedDNS(route,rules)[0].id,apple.id);
  const available=graph.dns.servers.map(x=>x.tag);
  const third=available.find(x=>!apple.servers.includes(x)&&x==="proxy-reserve");
  const servers=[...apple.servers].reverse().concat(third);
  const changed=replaceDNSCascade(rules,apple.id,servers,"2s",available);
  assert.deepEqual(dnsCascades(changed).find(x=>x.id===apple.id).servers,servers);
  assert.deepEqual(changed.slice(0,apple.indices[0]),rules.slice(0,apple.indices[0]));
  assert.deepEqual(changed.slice(apple.indices[0]+7),rules.slice(apple.indices.at(-1)+1));
  assert.throws(()=>replaceDNSCascade([...rules,{action:"respond",match_response:apple.id}],apple.id,servers,"2s",available));
});
