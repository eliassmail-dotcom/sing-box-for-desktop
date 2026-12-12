export type GraphValue=null|boolean|number|string|GraphValue[]|{[key:string]:GraphValue};
export type GraphEdit={path:Array<{key:string}|{tag:string;kind:string}>;expected?:string;value?:string};
export function graphEqual(a:unknown,b:unknown):boolean;
export function makeGraphEdits(base:GraphValue,draft:GraphValue):GraphEdit[];

export function routeSetTags(rule:Record<string,GraphValue>):string[];
export function isSimpleSetRule(rule:Record<string,GraphValue>):boolean;
export function isProtectedRouteRule(rule:Record<string,GraphValue>,endpoints:string[]):boolean;
export function retargetRule(rules:GraphValue[],index:number,ruleSet:string|undefined,target:string,available:string[],endpoints:string[]):GraphValue[];
