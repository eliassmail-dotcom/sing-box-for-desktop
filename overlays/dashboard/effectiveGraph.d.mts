export type GraphValue=null|boolean|number|string|GraphValue[]|{[key:string]:GraphValue};
export type GraphEdit={path:Array<{key:string}|{tag:string;kind:string}>;expected?:string;value?:string};
export function graphEqual(a:unknown,b:unknown):boolean;
export function makeGraphEdits(base:GraphValue,draft:GraphValue):GraphEdit[];
export type DestinationGroup={id:string;title:string;target:string;indices:number[];ruleSets:string[]};
export function destinationGroups(rules:GraphValue[]):DestinationGroup[];
