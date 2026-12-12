export interface GeneratorRecipe { sourceKind: "url"|"paste"; source: string; variables: Record<string,string>; query: Record<string,string>; policy: Record<string,unknown>; archivedOverrides?: Record<string,unknown>; }
export interface GeneratorResult { ok: true; json?: string; baselineJSON?: string; catalog?: Array<Record<string,unknown>>; profiles?: Array<Record<string,unknown>>; nodeCount?: number; sourceNodeCount?: number; generationError?: string|null; }
export interface GeneratedProfile { result: GeneratorResult; raw: string; origin: string; recipe: GeneratorRecipe; compilerCommit: string; digest: string; }
export function normalizeRecipe(input: unknown): GeneratorRecipe;
export function compileLocalProfile(raw:string,input:unknown,mode?:"generate"|"preview"|"inspect"):GeneratorResult;
export function generateLocalProfile(input:unknown,options?:{mode?:"generate"|"preview"|"inspect";snapshot?:string;previousSnapshot?:string;fetcher?:typeof fetch}):Promise<GeneratedProfile>;
export class GeneratorFailure extends Error { readonly code:string; }
