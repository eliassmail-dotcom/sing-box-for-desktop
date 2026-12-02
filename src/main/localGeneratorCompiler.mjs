import vm from "node:vm";
import { createHash } from "node:crypto";
import { compilerSource, appleCompilerCommit } from "./localGeneratorBundle.mjs";

export const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const MAX_SETTINGS_BYTES = 120_000;
const MAX_POLICY_BYTES = 1_000_000;
const MAX_OUTPUT_BYTES = 16 * 1024 * 1024;
const byteLength = value => Buffer.byteLength(value, "utf8");
const plain = value => value !== null && typeof value === "object" && !Array.isArray(value);
const own = (obj,key) => Object.hasOwn(obj,key);
export class GeneratorFailure extends Error {
  constructor(code) { super(code); this.name = "GeneratorFailure"; this.code = code; }
}
const fail = code => { throw new GeneratorFailure(code); };
function stringMap(input) {
  if (!plain(input)) fail("INVALID_SETTINGS");
  const result = Object.create(null);
  for (const [k,v] of Object.entries(input)) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k) || typeof v !== "string" ||
        ["__proto__","constructor","prototype"].includes(k)) fail("INVALID_SETTINGS");
    result[k] = v;
  }
  return result;
}
function sourceURL(raw) {
  let url;
  try { url = new URL(raw); } catch { fail("INVALID_SOURCE_URL"); }
  if (url.protocol !== "https:" || !url.hostname || url.username || url.password)
    fail("INVALID_SOURCE_URL");
  const host = url.hostname.toLowerCase().replace(/\.$/,"");
  if (/(^|\.)functions\.yandexcloud\.(net|ru)$/.test(host)) fail("CLOUD_GENERATOR_URL_NOT_SOURCE");
  return url;
}
export function normalizeRecipe(input) {
  if (!plain(input) || !["url","paste"].includes(input.sourceKind) ||
      typeof input.source !== "string") fail("INVALID_RECIPE");
  const source = input.source.trim();
  if (!source || byteLength(source) > MAX_SOURCE_BYTES) fail("INVALID_SOURCE_SIZE");
  if (input.sourceKind === "url") {
    if (byteLength(source) > 16000) fail("INVALID_SOURCE_URL");
    sourceURL(source);
  }
  const variables = stringMap(input.variables ?? {});
  const query = stringMap(input.query ?? {});
  query.platform = "windows";
  delete query.localdev;
  if (!own(query,"white")) query.white = "true";
  if (query.gmode !== "true") delete query.gemini_dns;
  const client = (variables.SUBSCRIPTION_CLIENT ?? "happ").toLowerCase();
  if (!["happ","legacy"].includes(client)) fail("INVALID_SOURCE_CLIENT");
  if (byteLength(JSON.stringify({variables,query})) > MAX_SETTINGS_BYTES) fail("SETTINGS_TOO_LARGE");
  const policy = input.policy ?? {};
  if (!plain(policy)) fail("INVALID_POLICY");
  let encodedPolicy;
  try { encodedPolicy = JSON.stringify(policy); } catch { fail("INVALID_POLICY"); }
  if (!encodedPolicy || byteLength(encodedPolicy) > MAX_POLICY_BYTES) fail("POLICY_TOO_LARGE");
  const parsedPolicy = JSON.parse(encodedPolicy);
  if (!plain(parsedPolicy)) fail("INVALID_POLICY");
  return {sourceKind:input.sourceKind,source,variables,query,policy:parsedPolicy};
}
const compiler = new vm.Script(compilerSource, {filename:"pinned-apple-generator.js"});
const invoke = new vm.Script("globalThis.__localYcGenerator(__ycInput)",{filename:"generator-invoke.js"});
export function compileLocalProfile(raw, input, mode="generate") {
  const recipe = normalizeRecipe(input);
  if (typeof raw !== "string" || !raw.trim() || byteLength(raw) > MAX_SOURCE_BYTES) fail("INVALID_SOURCE_SIZE");
  if (!["generate","preview","inspect"].includes(mode)) fail("INVALID_MODE");
  // Only the pinned, reviewed compiler is executable. Inputs are JSON data.
  // vm provides timeout and a narrow host interface; it is not a security sandbox for arbitrary JS.
  const context = vm.createContext({
    URL, URLSearchParams, TextEncoder, TextDecoder, atob, structuredClone,
    __ycInput:JSON.stringify({raw,env:recipe.variables,query:recipe.query,policy:recipe.policy,mode})
  },{codeGeneration:{strings:false,wasm:false}});
  let result;
  try {
    compiler.runInContext(context,{timeout:10000});
    const encoded = invoke.runInContext(context,{timeout:10000});
    if (typeof encoded !== "string" || byteLength(encoded)>MAX_OUTPUT_BYTES) fail("OUTPUT_TOO_LARGE");
    result = JSON.parse(encoded);
  } catch (e) {
    if (e instanceof GeneratorFailure) throw e;
    fail("COMPILER_EXECUTION_FAILED");
  }
  if (!plain(result) || result.ok !== true) {
    const code = typeof result?.error === "string" && /^[A-Z0-9_]{1,100}$/.test(result.error)
      ? result.error : "GENERATION_FAILED";
    fail(code);
  }
  if (mode === "generate") {
    if (typeof result.json !== "string") fail("INVALID_JSON_OUTPUT");
    try { if (!plain(JSON.parse(result.json))) fail("INVALID_JSON_OUTPUT"); }
    catch { fail("INVALID_JSON_OUTPUT"); }
  } else if (!Array.isArray(result.catalog)) fail("INVALID_CATALOG_OUTPUT");
  // Windows B90 policy: the daemon owns interface selection, not the config.
  // Keep the shared Apple compiler byte-identical and apply this explicit platform delta.
  if (typeof result.json === "string") {
    const graph = JSON.parse(result.json);
    if (plain(graph.route)) delete graph.route.auto_detect_interface;
    result.json = JSON.stringify(graph, null, 2) + "\n";
  }
  return result;
}
function safeHeader(value, limit=128) {
  if (typeof value !== "string") return undefined;
  const trimmed=value.trim();
  return trimmed && trimmed.length<=limit && !/[\x00-\x1f\x7f]/.test(trimmed) ? trimmed : undefined;
}
export function sourceHeaders(mode, variables) {
  const headers={"User-Agent":"sing-box-LX","Accept":"application/json,text/plain,*/*"};
  if(mode!=="happ")return headers;
  headers["User-Agent"]=safeHeader(variables.SUBSCRIPTION_HAPP_USER_AGENT)??"Happ/6.4.0";
  headers["X-Device-Os"]="Windows";
  headers["X-Device-Locale"]=safeHeader(variables.SUBSCRIPTION_HAPP_LOCALE,32)??"ru";
  for(const [name,key] of [["X-Hwid","SUBSCRIPTION_HAPP_HWID"],["X-Ver-Os","SUBSCRIPTION_HAPP_OS_VERSION"],["X-Device-Model","SUBSCRIPTION_HAPP_DEVICE_MODEL"]]){
    const value=safeHeader(variables[key]); if(value)headers[name]=value;
  }
  return headers;
}
export async function fetchSource(rawURL, headers, fetcher=fetch) {
  let url=sourceURL(rawURL);
  const signal=AbortSignal.timeout(12000);
  for(let i=0;i<=3;i++){
    let response;
    try{response=await fetcher(url,{headers,signal,redirect:"manual",cache:"no-store",credentials:"omit"});}
    catch{fail("SOURCE_NETWORK_FAILED");}
    if([301,302,303,307,308].includes(response.status)){
      await response.body?.cancel().catch(()=>{});
      const location=response.headers.get("location");
      if(i===3||!location)fail("SOURCE_REDIRECT_FAILED");
      let next;
      try{next=new URL(location,url);}catch{fail("SOURCE_REDIRECT_FAILED");}
      url=sourceURL(next.href);
      continue;
    }
    if(!response.ok){await response.body?.cancel().catch(()=>{});fail("SOURCE_HTTP_FAILED");}
    if(Number(response.headers.get("content-length"))>MAX_SOURCE_BYTES){await response.body?.cancel().catch(()=>{});fail("INVALID_SOURCE_SIZE");}
    if(!response.body)fail("INVALID_SOURCE_SIZE");
    const reader=response.body.getReader(), chunks=[];
    let size=0;
    try{
      for(;;){
        const {done,value}=await reader.read();
        if(done)break;
        size+=value.byteLength;
        if(size>MAX_SOURCE_BYTES)fail("INVALID_SOURCE_SIZE");
        chunks.push(Buffer.from(value));
      }
    }catch(e){await reader.cancel().catch(()=>{});if(e instanceof GeneratorFailure)throw e;fail("SOURCE_NETWORK_FAILED");}
    finally{reader.releaseLock();}
    try{
      const body=new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks,size));
      if(!body.trim())fail("INVALID_SOURCE_SIZE");
      return body;
    }catch{fail("INVALID_SOURCE_SIZE");}
  }
  fail("SOURCE_REDIRECT_FAILED");
}
export async function generateLocalProfile(input, {mode="generate",snapshot,fetcher=fetch}={}) {
  const recipe=normalizeRecipe(input);
  const compile=(raw,origin)=>{
    const result=compileLocalProfile(raw,recipe,mode);
    if(mode==="preview"&&!result.catalog.some(n=>n.protocol==="vless"&&(n.supported??n.reason!=="unsupported_node")&&n.server!=="0.0.0.0"))
      fail("SUBSCRIPTION_NO_USABLE_NODES");
    return {result,raw,origin,recipe,compilerCommit:appleCompilerCommit,
      digest:createHash("sha256").update(JSON.stringify({raw,recipe})).digest("hex")};
  };
  if(recipe.sourceKind==="paste")return compile(recipe.source,"paste");
  if(typeof snapshot==="string")return compile(snapshot,"snapshot");
  const client=(recipe.variables.SUBSCRIPTION_CLIENT??"happ").toLowerCase();
  let last;
  for(const modeName of client==="legacy"?["legacy"]:["happ","legacy"]){
    try{return compile(await fetchSource(recipe.source,sourceHeaders(modeName,recipe.variables),fetcher),modeName);}
    catch(e){
      last=e;
      if(!(e instanceof GeneratorFailure)||!["SOURCE_HTTP_FAILED","INVALID_SOURCE_SIZE","SUBSCRIPTION_NO_USABLE_NODES"].includes(e.code))throw e;
    }
  }
  throw last;
}
