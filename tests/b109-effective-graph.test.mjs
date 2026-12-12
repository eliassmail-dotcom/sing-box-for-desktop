import assert from "node:assert/strict";
import test from "node:test";
import {compileLocalProfile} from "../src/main/localGeneratorCompiler.mjs";
import {makeGraphEdits,graphEqual} from "../overlays/dashboard/effectiveGraph.mjs";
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
