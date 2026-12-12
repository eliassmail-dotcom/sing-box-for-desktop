import { settingsDatabase } from "./database";
import { generateLocalProfile, normalizeRecipe, type GeneratedProfile } from "./localGeneratorCompiler.mjs";
import type { GeneratorPreview, GeneratorRecipe } from "../shared/ipc";

interface GeneratorRow {
  recipe: string;
  snapshot: string;
  digest: string;
  compiler_commit: string;
  refreshable: number;
}
export function generatorRecordMeta(id: string): {refreshable:number}|undefined {
  return settingsDatabase().prepare("SELECT refreshable FROM local_generator_profiles WHERE profile_id = ?").get(id) as {refreshable:number}|undefined;
}
export function generatorRecord(id: string): GeneratorRow | undefined {
  return settingsDatabase().prepare("SELECT * FROM local_generator_profiles WHERE profile_id = ?").get(id) as GeneratorRow | undefined;
}
export function readGeneratorRecipe(id: string): GeneratorRecipe | null {
  const row=generatorRecord(id);
  return row ? normalizeRecipe(JSON.parse(row.recipe)) : null;
}
export function saveGeneratorRecord(id: string, generated: GeneratedProfile): void {
  // The same protected application user-data directory as the existing profile JSON.
  // Never expose recipe/source bodies in profile lists, errors or diagnostic logs.
  settingsDatabase().prepare(`INSERT INTO local_generator_profiles
    (profile_id,recipe,snapshot,digest,compiler_commit,refreshable) VALUES (?,?,?,?,?,?)
    ON CONFLICT(profile_id) DO UPDATE SET recipe=excluded.recipe,snapshot=excluded.snapshot,
      digest=excluded.digest,compiler_commit=excluded.compiler_commit,refreshable=excluded.refreshable`)
    .run(id,JSON.stringify(generated.recipe),generated.raw,generated.digest,generated.compilerCommit,generated.recipe.sourceKind==="url"?1:0);
}
export function removeGeneratorRecord(id: string): void {
  settingsDatabase().prepare("DELETE FROM local_generator_profiles WHERE profile_id = ?").run(id);
}

interface PendingPreview { generated: GeneratedProfile; targetId?: string; expires: number; priorDigest?: string; migrationURL?: string; }
const tickets = new Map<string, PendingPreview>();
const sourceDrafts = new Map<string,{signature:string;targetId?:string;raw:string;expires:number}>();
const expire = () => {
  for (const [key,value] of tickets) if (value.expires<=Date.now()) tickets.delete(key);
  for (const [key,value] of sourceDrafts) if (value.expires<=Date.now()) sourceDrafts.delete(key);
};
function sourceSignature(recipe: GeneratorRecipe): string {
  return JSON.stringify([recipe.sourceKind,recipe.source,Object.entries(recipe.variables).filter(([k])=>k.startsWith("SUBSCRIPTION_")).sort()]);
}
export async function makeGeneratorPreview(input: GeneratorRecipe, id: string|undefined, fresh: boolean,
  validate: (json: string)=>Promise<void>, draftId?:string, mode:"generate"|"inspect"="generate", migrationURL?:string): Promise<GeneratorPreview> {
  const recipe=normalizeRecipe(input);
  expire();
  if(draftId!==undefined&&!/^[0-9a-f-]{36}$/i.test(draftId))throw new Error("INVALID_DRAFT_ID");
  const old=id?generatorRecord(id):undefined;
  const oldRecipe=old?normalizeRecipe(JSON.parse(old.recipe)):null;
  const signature=sourceSignature(recipe);
  const draft=draftId?sourceDrafts.get(draftId):undefined;
  const accepted=draft?.signature===signature&&draft.targetId===id?draft.raw:
    old&&oldRecipe&&sourceSignature(oldRecipe)===signature?old.snapshot:undefined;
  const generated=await generateLocalProfile(recipe,{mode,snapshot:fresh?undefined:accepted,previousSnapshot:accepted});
  const json=generated.result.json??"";
  if(mode==="generate") {
    if(!json)throw new Error("GENERATION_FAILED");
    try { await validate(json); } catch { throw new Error("CORE_CONFIG_VALIDATION_FAILED"); }
  }
  if(draftId){
    while(sourceDrafts.size>=3)sourceDrafts.delete(sourceDrafts.keys().next().value!);
    sourceDrafts.set(draftId,{signature,targetId:id,raw:generated.raw,expires:Date.now()+10*60*1000});
  }
  let ticket="";
  if(mode==="generate"){
    while(tickets.size>=3) tickets.delete(tickets.keys().next().value!);
    ticket=crypto.randomUUID();
    tickets.set(ticket,{generated,targetId:id,expires:Date.now()+10*60*1000,priorDigest:old?.digest,migrationURL});
  }
  return {ticket,json,baselineJSON:generated.result.baselineJSON,catalog:generated.result.catalog??[],profiles:generated.result.profiles??[],
    nodeCount:generated.result.nodeCount??0,origin:generated.origin,compilerCommit:generated.compilerCommit,
    policy:generated.recipe.policy,archivedOverrides:generated.recipe.archivedOverrides??{},generationError:generated.result.generationError??undefined};
}
export function getGeneratorTicket(ticket: string, id?: string, checkTarget=false): PendingPreview {
  expire();
  const entry=tickets.get(ticket);
  if(!entry)throw new Error("GENERATOR_PREVIEW_EXPIRED");
  if(checkTarget && (entry.targetId!==id || (id && generatorRecord(id)?.digest!==entry.priorDigest)))
    throw new Error("GENERATOR_PROFILE_CHANGED");
  return entry;
}
export function consumeGeneratorTicket(ticket:string):void { tickets.delete(ticket); }
