export type GraphValue=null|boolean|number|string|GraphValue[]|{[key:string]:GraphValue};
export type GraphEdit={path:Array<{key:string}|{tag:string;kind:string}>;expected?:string;value?:string};
export function graphEqual(a:unknown,b:unknown):boolean;
export function makeGraphEdits(base:GraphValue,draft:GraphValue):GraphEdit[];

export function routeSetTags(rule:Record<string,GraphValue>):string[];
export function isSimpleSetRule(rule:Record<string,GraphValue>):boolean;
export function isProtectedRouteRule(rule:Record<string,GraphValue>,endpoints:string[]):boolean;
export function retargetRule(rules:GraphValue[],index:number,ruleSet:string|undefined,target:string,available:string[],endpoints:string[]):GraphValue[];

export const editableMatchFields:string[];
export function systemBoundary(rules:GraphValue[]):number;
export function ordinaryScope(scope:Record<string,GraphValue>,depth?:number):boolean;
export function protectedAt(rules:GraphValue[],index:number,endpoints:string[]):boolean;
export function validateOrdinaryRule(rule:Record<string,GraphValue>,available:string[],endpoints:string[]):Record<string,GraphValue>;
export function moveRule(rules:GraphValue[],index:number,direction:number,endpoints:string[]):GraphValue[];

export type DNSCascade={id:string;indices:number[];scope:Record<string,GraphValue>;servers:string[];timeout:string;writable:boolean};
export function dnsCascades(rules:GraphValue[]):DNSCascade[];
export function linkedDNS(rule:Record<string,GraphValue>,rules:GraphValue[]):DNSCascade[];
export function replaceDNSCascade(rules:GraphValue[],id:string,servers:string[],timeout:string,available:string[]):GraphValue[];
