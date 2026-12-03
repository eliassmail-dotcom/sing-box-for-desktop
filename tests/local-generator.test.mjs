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
  assert.equal(appleCompilerCommit,"967e6ad1897234ba0b6c411cd816a044f5dc7527");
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
    const tuns=graph.inbounds.filter(x=>x.type==='tun');
    assert.ok(tuns.length>0);
    assert.ok(tuns.every(tun=>!Object.hasOwn(tun,'strict_route')));
  }
});
test("preview and inspect use identical classification policy",()=>{
  const recipe=normalizeRecipe(make({}, {criteria:{},filters:[],overrides:{}}));
  for(const mode of ["preview","inspect"])assert.deepEqual(compileLocalProfile(raw,recipe,mode),reference(raw,recipe,mode));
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

test("B95 Windows network safety: TUN bindings and LAN bypass on combined policy",()=>{
  const query={corp:"true",corp_demo:"true",ruchain:"true",tail:"true",tail_vpn:"true",gmode:"true",gemini_dns:"true",localdev:"true",sniff_guard:"true",dedup:"true",fallback:"true"};
  const recipe=normalizeRecipe(make(query));
  assert.equal(recipe.query.localdev,undefined);
  const result=compileLocalProfile(raw,recipe);
  const graph=JSON.parse(result.json);
  assert.equal(graph.route.auto_detect_interface,true);
  const tun=graph.inbounds.find(x=>x.type==="tun");assert.ok(tun);
  assert.equal(Object.hasOwn(tun,"strict_route"),false);
  assert.deepEqual(graph.route.rules[1],{type:"logical",mode:"or",rules:[{protocol:"dns"},{port:53}],action:"hijack-dns"});
  assert.deepEqual(result,reference(raw,recipe));
});
