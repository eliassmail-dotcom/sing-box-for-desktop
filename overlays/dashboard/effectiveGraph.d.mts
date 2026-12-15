export type GraphValue=null|boolean|number|string|GraphValue[]|{[key:string]:GraphValue};
export type GraphEdit={path:Array<{key:string}|{tag:string;kind:string}>;expected?:string;value?:string};
export function graphEqual(a:unknown,b:unknown):boolean;
export function makeGraphEdits(base:GraphValue,draft:GraphValue):GraphEdit[];
export type DestinationGroup={id:string;title:string;target:string;indices:number[];ruleSets:string[]};
export function destinationGroups(rules:GraphValue[]):DestinationGroup[];
export function graphFields(scope:string):{key:string;kind:string}[];
export function graphTemplates(scope:string):{title:string;value:GraphValue}[];
export function graphChoices(field:string,scope:string):string[];
export function graphElementKind(scope:string):string;

export function serviceTitle(rule:GraphValue):string|null;
export function linkedDNSIndices(group:DestinationGroup,rules:GraphValue[]):number[];
export function orderedGraphKeys(object:Record<string,GraphValue>):string[];
export function ruleSetChangingType(value:GraphValue,type:string):GraphValue;
export function isProcessingRule(value:GraphValue):boolean;
export function graphLabel(key:string):string;
export function graphChoiceLabel(field:string,value:string):string;
