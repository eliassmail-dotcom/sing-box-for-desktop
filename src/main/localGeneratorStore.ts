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

interface PendingPreview { generated: GeneratedProfile; targetId?: string; expires: number; priorDigest?: string; }
const tickets = new Map<string, PendingPreview>();
const expire = () => {
  for (const [key,value] of tickets) if (value.expires<=Date.now()) tickets.delete(key);
};
function sourceSignature(recipe: GeneratorRecipe): string {
  return JSON.stringify([recipe.sourceKind,recipe.source,Object.entries(recipe.variables).filter(([k])=>k.startsWith("SUBSCRIPTION_")).sort()]);
}
export async function makeGeneratorPreview(input: GeneratorRecipe, id: string|undefined, fresh: boolean,
  validate: (json: string)=>Promise<void>): Promise<GeneratorPreview> {
  const recipe=normalizeRecipe(input);
  const old=id?generatorRecord(id):undefined;
  const oldRecipe=old?normalizeRecipe(JSON.parse(old.recipe)):null;
  const snapshot=!fresh&&old&&oldRecipe&&sourceSignature(oldRecipe)===sourceSignature(recipe)?old.snapshot:undefined;
  const generated=await generateLocalProfile(recipe,{snapshot});
  const json=generated.result.json;
  if (!json) throw new Error("GENERATION_FAILED");
  try { await validate(json); } catch { throw new Error("CORE_CONFIG_VALIDATION_FAILED"); }
  expire();
  // Bound memory use and hold only a few recent reviewed graphs.
  while(tickets.size>=3) tickets.delete(tickets.keys().next().value!);
  const ticket=crypto.randomUUID();
  tickets.set(ticket,{generated,targetId:id,expires:Date.now()+10*60*1000,priorDigest:old?.digest});
  return {ticket,json,catalog:generated.result.catalog??[],profiles:generated.result.profiles??[],
    nodeCount:generated.result.nodeCount??0,origin:generated.origin,compilerCommit:generated.compilerCommit};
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
