import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import type { DesktopHost, DesktopProfile, DesktopGeneratorRecipe, DesktopGeneratorPreview } from "../app/desktop";
import { showError } from "../app/errorStore";
import { Button, Dialog, Field, Toggle } from "../components/ui";
import { destinationGroups, linkedDNSIndices, orderedGraphKeys, ruleSetChangingType, isProcessingRule, graphLabel, graphChoiceLabel, graphFields, graphTemplates, graphChoices, graphElementKind, graphEqual, makeGraphEdits, type GraphValue } from "../lib/effectiveGraph.mjs";

type Rule={id:string;field:string;match:string;action:string;value:string;exclusionScope?:string};
type Manual={enabled?:boolean;white?:boolean;russia?:boolean;gemini?:boolean;claude?:boolean;labels?:string[];excludedLabels?:string[];priority?:number};
type Policy=Record<string,unknown>&{criteria:Record<string,Rule[]>;filters:Rule[];overrides:Record<string,Manual>};
const defaultVariables={EXCLUDED_NODE_NAME_PARTS:"Россия",WHITELIST_NODE_NAME_PARTS:"белый",RUSSIA_CHAIN_NODE_NAME_PARTS:"Россия",GEMINI_NODES:"Gemini",CLAUDE_NODES:"Claude"};
const freshRecipe=():DesktopGeneratorRecipe=>({sourceKind:"url",source:"",query:{white:"true",platform:"windows"},variables:defaultVariables,policy:{criteria:{},filters:[],overrides:{}}});
const policyFrom=(value:Record<string,unknown>):Policy=>({...value,criteria:(value.criteria??{}) as Policy["criteria"],filters:(value.filters??[]) as Rule[],overrides:(value.overrides??{}) as Policy["overrides"]});
const fields=[["name","Название"],["connectionName","Подключение"],["profileName","Профиль провайдера"],["protocol","Протокол"],["transport","Транспорт"],["security","Защита"],["server","Сервер"],["sni","SNI"],["port","Порт"]];
const matches=[["contains","Содержит"],["exact","Равно"],["prefix","Начинается с"],["suffix","Заканчивается на"],["regex","Regex"],["range","Диапазон"]];
const categories=[["white","Белые"],["russia","Россия"],["gemini","Gemini"],["claude","Claude"],["exclude","Исключения"],["base","Основные"],["pool:base","Пул Основные"],["pool:white","Пул Белые"],["pool:russia","Пул Россия"],["pool:gemini","Пул Gemini"],["pool:claude","Пул Claude"],["technical","Служебные профили"],["filters","Общие фильтры"]];
const routing=[["white","Белые списки"],["ruchain","Цепочки через Россию"],["gmode","Google / Gemini"],["gemini_dns","Отдельный DNS Gemini"],["cmode","Anthropic / Claude"],["corp","Корпоративный VPN"],["corp_demo","Demo VPN"]];
const transport=[["ip_race","IP Race"],["direct_frag","Direct Fragment"],["hybrid_check","Hybrid Check"],["sniff_guard","Sniff Guard"],["dedup","Дедупликация"],["fallback","Резервирование провайдера"],["no_xhttp","Исключить XHTTP"],["int","Прерывать соединения при переключении"]];
const select=(value:string,onChange:(v:string)=>void,items:string[][],disabled=false)=><select className="input" value={value} disabled={disabled} onChange={e=>onChange(e.target.value)}>{items.map(([v,label])=><option key={v} value={v}>{label}</option>)}</select>;
const formatVariables=(variables:Record<string,string>)=>Object.entries(variables).map(([k,v])=>k+"="+v).join("\n");
// SVC-001 UX: raw generator error codes are a machine contract; users get an
// actionable description instead of the code alone (parity with iOS).
const friendlyGenerationError=(raw:string):string=>{
  const messages:Record<string,string>={
    NO_CLAUDE_NODES_MATCHED:"Claude: среди узлов подписки нет совпадений с фильтром CLAUDE_NODES. Задайте фрагменты имён нужных узлов (например: Чехия) в переменных генератора или включите узлы в категории Claude.",
    CLAUDE_NODES_NOT_CONFIGURED:"Claude: не задан фильтр узлов CLAUDE_NODES. Укажите фрагменты имён узлов для пула Claude в переменных генератора.",
    CLAUDE_RESERVED_TAG_COLLISION:"Claude: имя одного из узлов подписки конфликтует с зарезервированным тегом группы Claude. Переименуйте или исключите этот узел.",
  };
  for(const code of Object.keys(messages))if(raw.endsWith(code))return messages[code]!;
  return raw;
};
function parseVariables(text:string):Record<string,string>{
  const values:Record<string,string>={};
  for(const raw of text.split(/\r?\n/)){
    const line=raw.trim(); if(!line||line.startsWith("#"))continue;
    const split=line.indexOf("="),key=line.slice(0,split).trim();
    if(split<1||!/^[A-Z_][A-Z0-9_]*$/.test(key)||Object.hasOwn(values,key))throw Error("Проверьте переменные: KEY=VALUE, без повторов");
    values[key]=line.slice(split+1).trim();
  }
  return values;
}
function makeRule(category:string):Rule{return {id:crypto.randomUUID(),field:category==="technical"?"profileName":"name",match:"contains",action:category==="exclude"?"exclude":"include",value:"",...(category==="exclude"?{exclusionScope:"all"}:{})};}
const originLabel:Record<string,string>={happ:"Happ · напрямую",legacy:"sing-box-LX · напрямую",paste:"Вставленный текст",snapshot:"Последняя принятая подписка"};

type StudioObject=Record<string,unknown>;
const object=(value:unknown):StudioObject=>value&&typeof value==="object"&&!Array.isArray(value)?value as StudioObject:{};
const objects=(value:unknown):StudioObject[]=>Array.isArray(value)?value.map(object):[];
const strings=(value:unknown):string[]=>Array.isArray(value)?value.filter((x):x is string=>typeof x==="string"):[];
const str=(value:unknown,fallback="")=>typeof value==="string"?value:fallback;
const makeId=()=>crypto.randomUUID().toUpperCase();
const pairs=(values:string[])=>values.map(v=>[v,v]);
const choices=(rows:StudioObject[])=>rows.map(x=>[str(x.id),str(x.title,str(x.id))]);
const withCurrent=(options:string[][],value:string)=>options.some(([v])=>v===value)||!value?options:[...options,[value,value+" · отсутствует"]];
// Inspect the validated effective graph, never expose endpoints, credentials
// or source URLs in diagnostics. This is a static view, not a live DNS probe.
function GraphDiagnostics({json}:{json:string}){
  const graph=useMemo(()=>{
    try{
      const root=object(JSON.parse(json)),dns=object(root.dns),route=object(root.route);
      const servers=objects(dns.servers),nodes=[...objects(root.outbounds),...objects(root.endpoints)];
      const resolver=(v:unknown)=>typeof v==="string"?v:str(object(v).server);
      const deps=(items:StudioObject[])=>items.map(n=>({tag:str(n.tag),type:str(n.type),detour:str(n.detour),resolver:resolver(n.domain_resolver),members:strings(n.servers)}));
      return {dnsFinal:str(dns.final),routeFinal:str(route.final),bootstrap:resolver(route.default_domain_resolver),dnsRules:objects(dns.rules).length,routeRules:objects(route.rules).length,ruleSets:objects(route.rule_set).length,servers:deps(servers),chains:deps(nodes.filter(n=>str(n.detour)||n.type==="chain")),groups:nodes.filter(n=>n.type==="urltest"||n.type==="selector").length};
    }catch{return null;}
  },[json]);
  if(!graph)return null;
  return <details><summary>DNS и маршрутизация · проверенный граф</summary>
    <p>DNS по умолчанию: {graph.dnsFinal||"Не задан явно"} · bootstrap: {graph.bootstrap||"Не задан явно"}</p>
    <p>Маршрут по умолчанию: {graph.routeFinal||"Не задан явно"} · правил DNS: {graph.dnsRules} · правил маршрутизации: {graph.routeRules} · наборов: {graph.ruleSets} · групп: {graph.groups}</p>
    <div style={{maxHeight:180,overflowY:"auto"}}>{graph.servers.map((n,i)=><div key={n.tag+":"+i}>
      <strong>{n.tag||"DNS"}</strong> · {n.type}{n.detour&&" · через "+n.detour}{n.resolver&&" · разрешение "+n.resolver}{n.members.length>0&&" · "+n.members.join(", ")}
    </div>)}</div>
    {graph.chains.length>0&&<details><summary>Цепочки и detour · {graph.chains.length}</summary><div style={{maxHeight:180,overflowY:"auto"}}>{graph.chains.map((n,i)=><div key={n.tag+":"+i}>{n.tag} · {n.type}{n.detour&&" → "+n.detour}{n.resolver&&" · DNS "+n.resolver}</div>)}</div></details>}
    <p style={{fontSize:12,color:"var(--text-faint)"}}>Это параметры сформированного JSON; фактическое состояние соединения может отличаться.</p>
  </details>;
}
type StudioFields=(row:StudioObject,patch:(delta:StudioObject)=>void)=>ReactNode;
function StudioList({title,rows,onChange,make,children}:{title:string;rows:StudioObject[];onChange:(rows:StudioObject[])=>void;make:()=>StudioObject;children:StudioFields}){
  const move=(i:number,delta:number)=>{const next=[...rows],j=i+delta;if(j<0||j>=next.length)return;[next[i],next[j]]=[next[j],next[i]];onChange(next);};
  return <details><summary>{title} · {rows.length}</summary>
    {rows.map((row,i)=><details key={str(row.id,String(i))} style={{margin:"6px 0 6px 10px"}}><summary>{str(row.title,str(row.kind,str(row.id,"Элемент")))} {row.enabled===false?" · выкл.":""}</summary>
      {children(row,delta=>onChange(rows.map((v,j)=>i===j?{...v,...delta}:v)))}
      <div className="row-actions"><Button disabled={i===0} onClick={()=>move(i,-1)}>↑</Button><Button disabled={i===rows.length-1} onClick={()=>move(i,1)}>↓</Button><Button onClick={()=>onChange(rows.filter((_,j)=>i!==j))}>Удалить</Button></div>
    </details>)}
    <Button onClick={()=>onChange([...rows,make()])}>Добавить</Button>
  </details>;
}
function StudioEditor({policy,onChange,query,preview}:{policy:Policy;onChange:(next:Policy)=>void;query:Record<string,string>;preview:DesktopGeneratorPreview|null}){
  const topology=object(policy.topology),resources=object(policy.resources),groups=objects(topology.groups),strategies=objects(topology.strategies),chains=objects(topology.chains),addresses=objects(policy.addressGroups),services=objects(policy.services),servers=objects(resources.dnsServers),schemes=objects(resources.dnsSchemes),ruleSets=objects(resources.ruleSets);
  const patchTopology=(delta:StudioObject)=>onChange({...policy,topology:{version:1,groups,strategies,chains,...topology,...delta}});
  const patchResources=(delta:StudioObject)=>onChange({...policy,resources:{version:1,dnsServers:servers,dnsSchemes:schemes,ruleSets,...resources,...delta}});
  const graph=(()=>{try{return object(JSON.parse(preview?.json??"{}"));}catch{return {};}})();
  const builtins=[...new Set(["direct","Стратегия","Авто","Gemini","corporate-vpn","cd-vpn","tailscale",...objects(graph.outbounds).map(x=>str(x.tag)),...objects(graph.endpoints).map(x=>str(x.tag))])].filter(Boolean);
  const routes=[...pairs(builtins),...strategies.map(x=>["cs2-strategy-"+str(x.id),str(x.title)]),...chains.map(x=>["cs2-chain-"+str(x.id),str(x.title)])].filter(([v],i,a)=>a.findIndex(([x])=>x===v)===i);
  const dnsTags=[...new Set(["bootstrap-resolver","proxy-primary","proxy-reserve","direct-primary","direct-reserve",...objects(object(graph.dns).servers).map(x=>str(x.tag)),...servers.map(x=>"cs2-dns-"+str(x.id))])].filter(Boolean);
  const dnsOptions=dnsTags.map(tag=>[tag,servers.find(x=>"cs2-dns-"+str(x.id)===tag)?.title as string??tag]);
  const title=(row:StudioObject,patch:(x:StudioObject)=>void)=><Field label="Название"><input className="input" value={str(row.title)} onChange={e=>patch({title:e.target.value})}/></Field>;
  const input=(label:string,row:StudioObject,key:string,patch:(x:StudioObject)=>void,placeholder="")=><Field label={label}><input className="input" placeholder={placeholder} value={str(row[key])} onChange={e=>patch({[key]:e.target.value||undefined})}/></Field>;
  const number=(label:string,row:StudioObject,key:string,patch:(x:StudioObject)=>void,min=1)=><Field label={label}><input type="number" min={min} className="input" value={typeof row[key]==="number"?String(row[key]):""} onChange={e=>patch({[key]:e.target.value===""?undefined:Number(e.target.value)})}/></Field>;
  const pick=(label:string,row:StudioObject,key:string,patch:(x:StudioObject)=>void,options:string[][],fallback="")=><Field label={label}>{select(str(row[key],fallback),v=>patch({[key]:v||undefined}),withCurrent(options,str(row[key],fallback)))}</Field>;
  const lines=(label:string,row:StudioObject,key:string,patch:(x:StudioObject)=>void)=><Field label={label}><textarea className="input" rows={3} value={strings(row[key]).join("\n")} onChange={e=>patch({[key]:e.target.value.split("\n")})}/></Field>;
  const tags=(label:string,row:StudioObject,key:string,patch:(x:StudioObject)=>void,options:string[][])=><Field label={label}><select className="input" multiple size={Math.min(6,Math.max(2,options.length))} value={strings(row[key])} onChange={e=>patch({[key]:Array.from(e.target.selectedOptions,x=>x.value)})}>{options.map(([v,l])=><option key={v} value={v}>{l}</option>)}</select></Field>;
  const bool=(label:string,row:StudioObject,key:string,patch:(x:StudioObject)=>void,def=false)=><Toggle label={label} value={typeof row[key]==="boolean"?row[key]===true:def} onChange={v=>patch({[key]:v})}/>;
  const methods=[["manual","Ручной"],["hold","Удержание"],["fastest","Быстрейший"],["failover","Резервирование"],["balancer","Балансировка"],["roundRobin","Round robin"]];
  const conditions=[["domain_suffix","Домен и поддомены"],["domain","Точный домен"],["domain_keyword","Ключевое слово"],["domain_regex","Regex"],["ip_cidr","IP / CIDR"],["rule_set","Набор правил"]];
  const presets=objects(policy.presetSelections),google=presets.find(x=>x.id==="google-gemini")??{id:"google-gemini",enabled:query.gmode==="true",dnsEnabled:query.gemini_dns==="true"};
  const patchGoogle=(delta:StudioObject)=>onChange({...policy,presetSelections:[...presets.filter(x=>x.id!=="google-gemini"),{...google,...delta}]});
  const claude=presets.find(x=>x.id==="anthropic-claude")??{id:"anthropic-claude",enabled:query.cmode==="true"};
  const patchClaude=(delta:StudioObject)=>onChange({...policy,presetSelections:[...presets.filter(x=>x.id!=="anthropic-claude"),{...claude,...delta}]});
  const [advanced,setAdvanced]=useState(false),[raw,setRaw]=useState(""),[templateTitle,setTemplateTitle]=useState("");
  const template=()=>({version:1,id:makeId(),revision:1,title:templateTitle.trim()||"Config Studio",services,topology:{version:1,groups,strategies,chains,...topology},presetSelections:presets,addressGroups:addresses,resources:{version:1,dnsServers:servers,dnsSchemes:schemes,ruleSets,...resources}});
  const validateTemplate=(incoming:StudioObject,exporting=false)=>{
    const t=object(incoming.topology),r=object(incoming.resources);
    if(incoming.version!==1||t.version!==1||r.version!==1||typeof incoming.title!=="string"||!incoming.title.trim()||incoming.title.length>160||!Number.isSafeInteger(incoming.revision)||Number(incoming.revision)<1||typeof incoming.id!=="string"||!incoming.id)throw Error("Некорректный шаблон Config Studio");
    for(const rows of [incoming.services,incoming.addressGroups,incoming.presetSelections,t.groups,t.strategies,t.chains,r.dnsServers,r.dnsSchemes,r.ruleSets]){
      if(!Array.isArray(rows)||rows.length>128)throw Error("Некорректный список в шаблоне Config Studio");
      const ids=new Set<string>();
      for(const row of rows){const item=object(row);if(typeof item.id!=="string"||!item.id||ids.has(item.id.toLowerCase()))throw Error("Пустой или повторяющийся ID в шаблоне");ids.add(item.id.toLowerCase());}
    }
    if(exporting)for(const row of [...objects(t.strategies),...objects(r.ruleSets)]){
      const value=str(row.probeURL??row.url);if(!value)continue;
      const u=new URL(value);
      if(u.username||u.password||value.includes("?")||value.includes("#"))throw Error("URL шаблона может содержать секреты. Удалите параметры и данные авторизации перед экспортом.");
    }
  };
  const accept=(incoming:StudioObject,replace:boolean)=>{
    validateTemplate(incoming);
    if(incoming.version!==1||!Array.isArray(incoming.services)||!Array.isArray(incoming.addressGroups)||!Array.isArray(incoming.presetSelections)||!incoming.topology||!incoming.resources)throw Error("Неподдерживаемый шаблон Config Studio");
    const merge=(local:StudioObject[],remote:unknown)=>replace?objects(remote):[...local,...objects(remote).filter(x=>!local.some(y=>y.id===x.id))];
    const t=object(incoming.topology),r=object(incoming.resources);
    onChange({...policy,services:merge(services,incoming.services),addressGroups:merge(addresses,incoming.addressGroups),presetSelections:merge(presets,incoming.presetSelections),topology:{version:1,groups:merge(groups,t.groups),strategies:merge(strategies,t.strategies),chains:merge(chains,t.chains)},resources:{version:1,dnsServers:merge(servers,r.dnsServers),dnsSchemes:merge(schemes,r.dnsSchemes),ruleSets:merge(ruleSets,r.ruleSets),defaultRoute:replace?r.defaultRoute:resources.defaultRoute??r.defaultRoute,defaultDnsSchemeId:replace?r.defaultDnsSchemeId:resources.defaultDnsSchemeId??r.defaultDnsSchemeId}});
  };
  return <details open><summary>Config Studio 2.0</summary>
    <details><summary>Готовые политики</summary>{bool("Google / Gemini",google,"enabled",patchGoogle)}{google.enabled===true&&bool("Отдельный DNS",google,"dnsEnabled",patchGoogle)}{bool("Anthropic / Claude",claude,"enabled",patchClaude)}</details>
    <StudioList title="Маршрутизация" rows={services} onChange={v=>onChange({...policy,services:v})} make={()=>({id:makeId(),title:"Новое правило",enabled:true,conditionKind:"domain_suffix",values:[],outbound:"direct",reject:false,dnsServers:[]})}>{(r,p)=><>{title(r,p)}{bool("Включено",r,"enabled",p,true)}{pick("Группа адресов",r,"addressGroupId",p,[["","Своё условие"],...choices(addresses)])}{!r.addressGroupId&&<>{pick("Условие",r,"conditionKind",p,conditions,"domain_suffix")}{lines("Значения (по одному на строку)",r,"values",p)}</>}{pick("Режим",r,"mode",p,[["","Все"],...pairs(["Rule","G-Smart","G-Direct","G-Proxy","G-Gemini"])])}<Field label="Действие">{select(r.reject===true?"reject":str(r.outbound),v=>p({reject:v==="reject",outbound:v==="reject"||!v?undefined:v}),withCurrent([["","Только DNS"],["reject","Блокировать"],...routes],r.reject===true?"reject":str(r.outbound)))}</Field>{pick("DNS-схема",r,"dnsSchemeId",p,[["","Без схемы"],...choices(schemes)])}{!r.dnsSchemeId&&lines("DNS-каскад (теги, по одному на строку)",r,"dnsServers",p)}</>}</StudioList>
    <StudioList title="Группы адресов" rows={addresses} onChange={v=>onChange({...policy,addressGroups:v})} make={()=>({id:makeId(),title:"Новая группа адресов",logic:"or",conditions:[]})}>{(r,p)=><>{title(r,p)}{pick("Логика",r,"logic",p,[["or","ИЛИ"],["and","И"]],"or")}<StudioList title="Условия" rows={objects(r.conditions)} onChange={v=>p({conditions:v})} make={()=>({id:makeId(),kind:"domain_suffix",values:[],negated:false})}>{(c,q)=><>{pick("Тип",c,"kind",q,[...conditions,["source_ip_cidr","IP источника"],["port","Порт"],["network","Сеть"],["protocol","Протокол"],["group","Вложенная группа"]])}{c.kind==="group"?pick("Группа",c,"groupId",q,[["","Выбрать"],...choices(addresses.filter(x=>x.id!==r.id))]):lines("Значения",c,"values",q)}{bool("НЕ",c,"negated",q)}</>}</StudioList></>}</StudioList>
    <StudioList title="Группы узлов" rows={groups} onChange={v=>patchTopology({groups:v})} make={()=>({id:makeId(),title:"Новая группа",members:[],filters:[],matchAll:true,includeAll:true})}>{(r,p)=><>{title(r,p)}{bool("Все подходящие узлы",r,"includeAll",p)}{bool("Все условия (И)",r,"matchAll",p,true)}<StudioList title="Фильтры" rows={objects(r.filters)} onChange={v=>p({filters:v})} make={()=>({id:makeId(),field:"name",match:"contains",action:"include",value:""})}>{(c,q)=><>{pick("Поле",c,"field",q,pairs(["name","country","protocol","transport","security","labels","white","russia","gemini","claude","catalogBase"]))}{pick("Сравнение",c,"match",q,matches.filter(([k])=>k!=="range"))}{pick("Действие",c,"action",q,[["include","Включить"],["exclude","Исключить"]])}{input("Значение",c,"value",q)}</>}</StudioList><StudioList title="Явные участники" rows={objects(r.members)} onChange={v=>p({members:v})} make={()=>({id:"direct",kind:"builtin"})}>{(c,q)=><>{pick("Тип",c,"kind",v=>q({...v,id:""}),[["builtin","Узел / встроенный объект"],["group","Группа"],["strategy","Стратегия"],["chain","Цепочка"],["connection","UUID подключения"],["logical","UUID логического узла"]])}{["connection","logical"].includes(str(c.kind))?input("UUID",c,"id",q):pick("Объект",c,"id",q,[["","Выбрать"],...(c.kind==="group"?choices(groups.filter(x=>x.id!==r.id)):c.kind==="strategy"?choices(strategies):c.kind==="chain"?choices(chains):pairs(builtins))])}</>}</StudioList></>}</StudioList>
    <StudioList title="Стратегии" rows={strategies} onChange={v=>patchTopology({strategies:v})} make={()=>({id:makeId(),title:"Новая стратегия",groupId:str(groups[0]?.id),mode:"manual",intervalSeconds:60,idleSeconds:180,tolerance:50,pool:3,poolTolerance:0,probeURL:"https://www.gstatic.com/generate_204"})}>{(r,p)=><>{title(r,p)}{pick("Группа",r,"groupId",p,[["","Выбрать"],...choices(groups)])}{pick("Алгоритм",r,"mode",p,methods,"manual")}{r.mode!=="manual"&&<>{number("Интервал, с",r,"intervalSeconds",p)}{number("Idle timeout, с",r,"idleSeconds",p)}{number("Допуск, мс",r,"tolerance",p,0)}{input("URL проверки",r,"probeURL",p)}{["balancer","roundRobin"].includes(str(r.mode))&&<>{number("Размер пула",r,"pool",p)}{number("Допуск пула",r,"poolTolerance",p,0)}</>}</>}{bool("Прерывать соединения",r,"interrupt",p)}</>}</StudioList>
    <StudioList title="Цепочки" rows={chains} onChange={v=>patchTopology({chains:v})} make={()=>({id:makeId(),title:"Новая цепочка",hops:[]})}>{(r,p)=><>{title(r,p)}<StudioList title="Hop" rows={objects(r.hops)} onChange={v=>p({hops:v})} make={()=>({id:makeId(),groupId:str(groups[0]?.id),mode:"manual",overrides:{}})}>{(h,q)=>{const o=object(h.overrides),u=(d:StudioObject)=>q({overrides:{...o,...d}});return <>{pick("Группа",h,"groupId",q,[["","Выбрать"],...choices(groups)])}{pick("Алгоритм",h,"mode",q,methods,"manual")}{pick("Фрагментация",o,"recordFragment",d=>u({recordFragment:d.recordFragment==="true"?true:d.recordFragment==="false"?false:undefined}),[["","По умолчанию"],["true","Да"],["false","Нет"]],o.recordFragment===undefined?"":String(o.recordFragment))}{pick("Key share",o,"keyShare",u,[["","По умолчанию"],["hybrid","Hybrid"],["classical","Classical"]])}{number("Тайм-аут, с",o,"connectTimeoutSeconds",u)}{pick("DNS",o,"dnsResolver",u,[["","По умолчанию"],...dnsOptions])}</>;}}</StudioList></>}</StudioList>
    <StudioList title="DNS-серверы и группы" rows={servers} onChange={v=>patchResources({dnsServers:v})} make={()=>({id:makeId(),title:"Новый DNS",type:"https",server:"",members:[],mode:"fastest",errorTTLSeconds:120,winTTLSeconds:300})}>{(r,p)=><>{title(r,p)}{pick("Тип",r,"type",p,pairs(["udp","tcp","tls","https","quic","h3","local","group","fakeip"]),"https")}{r.type==="group"?<>{tags("Участники",r,"members",p,dnsOptions.filter(([x])=>x!=="cs2-dns-"+r.id))}{pick("Алгоритм",r,"mode",p,pairs(["stable","fastest","parallel"]),"fastest")}{number("TTL ошибки, с",r,"errorTTLSeconds",p)}{number("TTL победителя, с",r,"winTTLSeconds",p)}</>:r.type==="fakeip"?<>{input("IPv4",r,"inet4Range",p)}{input("IPv6",r,"inet6Range",p)}</>:r.type!=="local"?<>{input("Сервер",r,"server",p)}{number("Порт",r,"port",p)}{input("SNI",r,"serverName",p)}{input("Path",r,"path",p)}{pick("Через",r,"detour",p,[["","По умолчанию"],...routes])}{pick("Bootstrap",r,"resolver",p,[["","По умолчанию"],...dnsOptions.filter(([x])=>x!=="cs2-dns-"+r.id)])}</>:null}</>}</StudioList>
    <StudioList title="DNS-схемы" rows={schemes} onChange={v=>patchResources({dnsSchemes:v})} make={()=>({id:makeId(),title:"Новая схема",servers:[]})}>{(r,p)=><>{title(r,p)}{lines("Каскад DNS (теги по порядку, до 3)",r,"servers",p)}<small>{dnsTags.join(" · ")}</small></>}</StudioList>
    <StudioList title="Наборы правил" rows={ruleSets} onChange={v=>patchResources({ruleSets:v})} make={()=>({id:makeId(),title:"Новый набор",format:"binary",url:"",updateSeconds:86400})}>{(r,p)=><>{title(r,p)}{pick("Формат",r,"format",p,[["binary","SRS"],["source","JSON"]],"binary")}{input("HTTPS URL",r,"url",p)}{number("Обновление, с",r,"updateSeconds",p)}</>}</StudioList>
    <details><summary>По умолчанию</summary>{pick("Маршрут",resources,"defaultRoute",patchResources,[["","xv.Standard"],...routes])}{pick("DNS",resources,"defaultDnsSchemeId",patchResources,[["","xv.Standard"],...choices(schemes)])}</details>
    <details><summary>Шаблоны · импорт / экспорт</summary><Field label="Название"><input className="input" value={templateTitle} onChange={e=>setTemplateTitle(e.target.value)}/></Field><Button onClick={()=>{try{const value=template();validateTemplate(value,true);const blob=new Blob([JSON.stringify(value,null,2)],{type:"application/json"});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download="config-studio-template.json";a.click();URL.revokeObjectURL(url);}catch(e){showError(e);}}}>Экспорт JSON</Button><Field label="Импортировать файл"><input type="file" accept=".json,application/json" onChange={e=>{const file=e.target.files?.[0];if(!file)return;if(file.size>2000000){showError(Error("Шаблон слишком большой"));return;}void file.text().then(text=>{setRaw(text);setAdvanced(true);}).catch(showError);}}/></Field><Button onClick={()=>{setRaw(JSON.stringify(template(),null,2));setAdvanced(true);}}>Редактировать JSON шаблона</Button>{advanced&&<><textarea className="input" rows={12} value={raw} onChange={e=>setRaw(e.target.value)}/><div className="row-actions"><Button onClick={()=>{try{accept(object(JSON.parse(raw)),false);setAdvanced(false);}catch(e){showError(e);}}}>Добавить без замены</Button><Button onClick={()=>{try{accept(object(JSON.parse(raw)),true);setAdvanced(false);}catch(e){showError(e);}}}>Заменить настройки Studio</Button><Button onClick={()=>setAdvanced(false)}>Отменить</Button></div></>}</details>
    <p>Изменения остаются черновиком до проверки и применения профиля.</p>
  </details>;
}

// Full structured editor of the accepted graph, including unknown fields.
const graphObject=(v:GraphValue):v is {[key:string]:GraphValue}=>v!==null&&typeof v==="object"&&!Array.isArray(v);
const secretField=(key:string)=>/password|passwd|secret|token|private.key|uuid|credential|authorization|cookie|api.key|short.id|(^|[_-])key$/i.test(key);
const graphInitial=(type:string):GraphValue=>type==="object"?{}:type==="array"?[]:type==="boolean"?false:type==="number"?0:type==="null"?null:"";
const graphSummary=(v:GraphValue,key=""):string=>{
  if(secretField(key))return "••••••";
  if(Array.isArray(v)){if(v.some(x=>x!==null&&typeof x==="object"))return String(v.length)+" элементов";return v.slice(0,4).map(x=>graphSummary(x,key)).join(", ")+(v.length>4?" … (+"+(v.length-4)+")":"");}
  if(graphObject(v))return String(v.tag??v.type??v.action??Object.keys(v).length+" полей");
  if(typeof v==="string"){
    if(/^[a-z][a-z0-9+.-]*:\/\//i.test(v)){try{const u=new URL(v);if(u.username||u.password||u.search)return u.origin+u.pathname+" · параметры скрыты";}catch{/* not URL */}}
    return v.slice(0,160);
  }
  return String(v);
};
const graphConditionSummary=(v:GraphValue,key=""):string=>{
  if(secretField(key))return "••••••";
  if(!graphObject(v))return graphSummary(v,key);
  const fields=["action","outbound","server","rule_set","domain","domain_suffix","domain_keyword","domain_regex","ip_cidr","source_ip_cidr","port","port_range","source_port","source_port_range","network","protocol","mode","invert","rules","strategy","type","format","url","detour"];
  return fields.filter(k=>Object.hasOwn(v,k)).map(k=>k+": "+graphSummary(v[k],k)).join(" · ")||graphSummary(v,key);
};
function GraphField({name,value,onChange,level=0,fieldKey=name,scope=fieldKey,initiallyOpen=false,referenceChoices={}}:{name:string;value:GraphValue;onChange:(v:GraphValue)=>void;level?:number;fieldKey?:string;scope?:string;initiallyOpen?:boolean;referenceChoices?:Record<string,string[]>}){
  const [open,setOpen]=useState(initiallyOpen),[newKey,setNewKey]=useState(""),[newType,setNewType]=useState(graphElementKind(scope)),[search,setSearch]=useState("");
  const add=()=>{
    if(Array.isArray(value))onChange([...value,graphInitial(newType)]);
    else if(graphObject(value)&&newKey.trim()&&!Object.hasOwn(value,newKey)&&!["__proto__","constructor","prototype"].includes(newKey)){onChange({...value,[newKey]:graphInitial(newType)});setNewKey("");}
  };
  if(Array.isArray(value)||graphObject(value)){
    const array=Array.isArray(value);
    const shown=graphObject(value)&&scope==="route.rule_set"?{...value,type:value.type||"inline",...(value.type==="remote"&&!Object.hasOwn(value,"url")?{url:""}:{}),...(value.type==="local"&&!Object.hasOwn(value,"path")?{path:""}:{}),...((value.type==="local"||value.type==="remote")&&!Object.hasOwn(value,"format")?{format:""}:{})}:value;
    const entries:[string,GraphValue][]=array?value.map((v,i)=>[String(i),v]):graphObject(shown)?orderedGraphKeys(shown).map(key=>[key,shown[key]]):[];
    const inlineList=array&&!["rules","servers","endpoints","inbounds","http_clients"].includes(fieldKey)&&!(scope==="route.rule_set")&&value.length<=8&&value.every(v=>v===null||typeof v==="string"||typeof v==="number"||typeof v==="boolean");
    const expanded=inlineList||open;
    const filter=search.trim().toLowerCase();
    return <details open={expanded} onToggle={e=>{if(!inlineList)setOpen(e.currentTarget.open);}} style={{marginLeft:level?8:0,marginBlock:4}}>
      <summary>{name} · {graphConditionSummary(value,fieldKey)}</summary>
      {expanded&&<div style={{padding:6}}>
        {entries.length>12&&<input className="input" placeholder="Поиск" value={search} onChange={e=>setSearch(e.target.value)}/>}
        {entries.filter(([key,v])=>!filter||key.toLowerCase().includes(filter)||graphConditionSummary(v,array?fieldKey:key).toLowerCase().includes(filter)).map(([key,v])=><div key={key} style={{borderBottom:"1px solid var(--border)",paddingBlock:4}}>
          <GraphField name={array?(graphObject(v)?String(v.tag??graphChoiceLabel("action",String(v.action??v.type??"№"+(Number(key)+1)))):"№"+(Number(key)+1)):graphLabel(key)} value={v} level={level+1} fieldKey={array?fieldKey:key} scope={array?scope:(scope?scope+"."+key:key)} initiallyOpen={scope==="route.rules"&&key==="rules"||scope==="route.rules.rules"} referenceChoices={referenceChoices} onChange={next=>{if(Array.isArray(value))onChange(value.map((x,i)=>i===Number(key)?next:x));else if(scope==="route.rule_set"&&key==="type"&&typeof next==="string"){const changed=ruleSetChangingType(value,next);if(graphObject(changed)&&Object.keys(value).some(k=>!Object.hasOwn(changed,k))&&!window.confirm("Изменить тип источника? Несовместимые поля будут удалены из черновика."))return;onChange(changed);}else if(scope==="route.rule_set"&&key==="format"&&next===""){const changed={...value};delete changed.format;onChange(changed);}else onChange({...value,[key]:next});}}/>
          <div className="row-actions">
            {Array.isArray(value)&&!filter&&<><Button disabled={Number(key)===0} onClick={()=>{const next=[...value],i=Number(key);[next[i-1],next[i]]=[next[i],next[i-1]];onChange(next);}}>↑</Button><Button disabled={Number(key)===value.length-1} onClick={()=>{const next=[...value],i=Number(key);[next[i+1],next[i]]=[next[i],next[i+1]];onChange(next);}}>↓</Button></>}
            <Button onClick={()=>{if(Array.isArray(value))onChange(value.filter((_,i)=>i!==Number(key)));else{const next={...value};delete next[key];onChange(next);}}}>Удалить</Button>
          </div>
        </div>)}
        {array?graphTemplates(scope).length>0&&<div className="row-actions" style={{flexWrap:"wrap"}}>{graphTemplates(scope).map(t=><Button key={t.title} onClick={()=>onChange([...(value as GraphValue[]),t.value])}>+ {t.title}</Button>)}</div>:
          graphObject(value)&&<div className="row-actions" style={{flexWrap:"wrap"}}>{graphFields(scope).filter(f=>!Object.hasOwn(value,f.key)).map(f=><Button key={f.key} onClick={()=>onChange({...value,[f.key]:graphInitial(f.kind)})}>+ {graphLabel(f.key)}</Button>)}</div>}
        <div className="row-actions" style={{flexWrap:"wrap"}}>
          {!array&&<input className="input" placeholder="Имя параметра" value={newKey} onChange={e=>setNewKey(e.target.value)}/>}
          <select className="input" value={newType} onChange={e=>setNewType(e.target.value)}>{[["string","Строка"],["number","Число"],["boolean","Да / нет"],["array","Список"],["object","Объект / правило"],["null","Null"]].map(([v,l])=><option key={v} value={v}>{l}</option>)}</select>
          <Button disabled={!array&&(!newKey.trim()||Object.hasOwn(value,newKey)||["__proto__","constructor","prototype"].includes(newKey))} onClick={add}>Добавить</Button>
        </div>
      </div>}
    </details>;
  }
  if(typeof value==="boolean")return <Toggle label={name} value={value} onChange={onChange}/>;
  if(value===null)return <Field label={name}><span>Null · не задано</span></Field>;
  if(typeof value==="number")return <Field label={name}><input className="input" type="number" step="any" value={value} onChange={e=>{if(e.target.value!==""&&Number.isFinite(Number(e.target.value)))onChange(Number(e.target.value));}}/></Field>;
  const parentScope=scope.includes(".")?scope.slice(0,scope.lastIndexOf(".")):scope;
  const preset=graphChoices(fieldKey,parentScope);
  const refs=fieldKey==="outbound"||fieldKey==="detour"||parentScope==="route"&&fieldKey==="final"?referenceChoices.outbound:parentScope==="dns.rules"&&fieldKey==="server"||parentScope==="dns"&&fieldKey==="final"?referenceChoices.dns:fieldKey==="rule_set"&&parentScope!=="route"?referenceChoices.rule_set:undefined;
  const choices=preset.length?preset:refs??[];
  if(choices.length&&typeof value==="string")return <Field label={name}><select className="input" value={value} onChange={e=>onChange(e.target.value)}>{(choices.includes(value)?choices:[value,...choices]).map(c=><option key={c} value={c}>{graphChoiceLabel(fieldKey,c)}</option>)}</select></Field>;
  return <Field label={name}><input className="input" type={secretField(fieldKey)?"password":"text"} value={value} onChange={e=>onChange(e.target.value)}/></Field>;
}
const actualSections:[string[],string][]=[
  [["route","rule_set"],"Наборы правил"],[["route","rules"],"Маршрутизация"],[["dns","servers"],"DNS-серверы и группы"],[["dns","rules"],"DNS-правила"],
  [["outbounds"],"Выходы, группы, стратегии и цепочки"],[["endpoints"],"Endpoints"],[["inbounds"],"Входы и TUN"],[["http_clients"],"HTTP-клиенты"],[["route"],"Все параметры маршрутизации"],[["dns"],"Все параметры DNS"],[["experimental"],"API и кэш"],[["lx"],"Параметры LX"]
];
function EffectiveStudio({preview,onCommit}:{preview:DesktopGeneratorPreview;onCommit:(draft:GraphValue)=>Promise<void>}){
  const latest=useMemo(()=>JSON.parse(preview.json) as GraphValue,[preview.json]);
  const [loadedJSON,setLoadedJSON]=useState(preview.json);
  const original=useMemo(()=>JSON.parse(loadedJSON) as GraphValue,[loadedJSON]);
  const [draft,setDraft]=useState<GraphValue>(original),[saving,setSaving]=useState(false);
  const stale=loadedJSON!==preview.json;
  const changed=!graphEqual(original,draft);
  useEffect(()=>{
    if(stale&&!saving&&(!changed||graphEqual(latest,draft))){
      setLoadedJSON(preview.json);setDraft(latest);
    }
  },[stale,saving,changed,latest,draft,preview.json]);
  const child=(path:string[])=>path.reduce<GraphValue|undefined>((v,k)=>v!==undefined&&graphObject(v)?v[k]:undefined,draft);
  const replace=(root:GraphValue,path:string[],value:GraphValue):GraphValue=>{
    if(!path.length)return value;
    const [key,...rest]=path;
    if(!graphObject(root))throw Error("INVALID_GRAPH");
    return {...root,[key]:replace(root[key]??{},rest,value)};
  };
  const routeRulesValue=child(["route","rules"]),ruleSetsValue=child(["route","rule_set"]);
  const routeRules=Array.isArray(routeRulesValue)?routeRulesValue:[];
  const ruleSets=Array.isArray(ruleSetsValue)?ruleSetsValue:[];
  const dnsRulesValue=child(["dns","rules"]),dnsRules=Array.isArray(dnsRulesValue)?dnsRulesValue:[];
  const tags=(path:string[])=>{const items=child(path);return Array.isArray(items)?items.flatMap(v=>graphObject(v)?(Array.isArray(v.tag)?v.tag:typeof v.tag==="string"?[v.tag]:[]).filter((s):s is string=>typeof s==="string"&&s.length>0):[]):[];};
  const referenceChoices={outbound:[...new Set([...tags(["outbounds"]),...tags(["endpoints"])])],dns:[...new Set(tags(["dns","servers"]))],rule_set:[...new Set(tags(["route","rule_set"]))]};
  const outboundValue=child(["outbounds"]),outbounds=Array.isArray(outboundValue)?outboundValue:[];
  const isGroup=(value:GraphValue)=>graphObject(value)&&["selector","urltest","chain"].includes(String(value.type));
  const replaceItem=(path:string[],index:number,value:GraphValue)=>setDraft(old=>{
    const current=path.reduce<GraphValue|undefined>((v,k)=>v!==undefined&&graphObject(v)?v[k]:undefined,old);
    if(!Array.isArray(current)||index<0||index>=current.length)return old;
    return replace(old,path,current.map((v,i)=>i===index?value:v));
  });
  return <details open><summary>Настройки профиля</summary>
    <p className="hint">Все действующие правила и списки из сформированного JSON. Изменения заменяют исходные значения. Windows сохраняет обязательные параметры привязки интерфейсов.</p>
    {stale&&changed&&<div role="alert" className="hint">Профиль обновился. Черновик сохранён, но применение заблокировано до перечитывания.<Button disabled={saving} onClick={()=>{setLoadedJSON(preview.json);setDraft(latest);}}>Отменить черновик и перечитать профиль</Button></div>}
    <fieldset disabled={saving} style={{border:0,padding:0,margin:0,minWidth:0}}>
      <details><summary>Маршрутизация</summary>
      <h4>Направления трафика</h4>
      {destinationGroups(routeRules).filter(group=>!group.indices.every(index=>isProcessingRule(routeRules[index]))).map(group=><details key={group.id}>
        <summary>{group.title} · {group.target} · {group.indices.length} правил</summary>
        {group.indices.map(index=><GraphField referenceChoices={referenceChoices} key={index} name={"Правило №"+(index+1)} fieldKey="rules" scope="route.rules" initiallyOpen={group.indices.length===1} value={routeRules[index]} onChange={v=>replaceItem(["route","rules"],index,v)}/>)}
        {linkedDNSIndices(group,dnsRules).length>0&&<div><strong>Связанные DNS-правила</strong>
          {linkedDNSIndices(group,dnsRules).map(index=><GraphField referenceChoices={referenceChoices} key={index} name={"DNS №"+(index+1)} fieldKey="rules" scope="dns.rules" value={dnsRules[index]} onChange={v=>replaceItem(["dns","rules"],index,v)}/>)}
        </div>}
        {group.ruleSets.map(tag=>{
          const matches=ruleSets.map((v,i)=>({v,i})).filter(({v})=>graphObject(v)&&v.tag===tag);
          return <div key={tag}><strong>Связанный набор: {tag}</strong>
            {!matches.length&&<p role="alert">Определение не найдено</p>}
            {matches.map(({v,i})=><GraphField referenceChoices={referenceChoices} key={i} name={tag} fieldKey="rule_set" scope="route.rule_set" value={v} onChange={next=>replaceItem(["route","rule_set"],i,next)}/>)}
          </div>;
        })}
      </details>)}
      {!routeRules.length&&<p className="hint">Правила ещё не настроены</p>}
      {typeof child(["route","final"])==="string"&&<GraphField referenceChoices={referenceChoices} name="Остальной трафик" value={child(["route","final"])!} fieldKey="final" scope="route.final" onChange={v=>setDraft(old=>replace(old,["route","final"],v))}/>}
      <h4>Обработка трафика</h4>
      {routeRules.map((rule,index)=>isProcessingRule(rule)&&<GraphField referenceChoices={referenceChoices} key={index} name={graphChoiceLabel("action",String(graphObject(rule)?rule.action:""))} fieldKey="rules" scope="route.rules" value={rule} onChange={v=>replaceItem(["route","rules"],index,v)}/>)}
      {actualSections.filter(([path])=>path[0]==="route"&&path.at(-1)!=="rule_set").map(([path,title])=><GraphField referenceChoices={referenceChoices} key={path.join(".")} name={title} fieldKey={path.at(-1)} scope={path.join(".")} value={child(path)??(path.at(-1)==="rules"?[]:{})} onChange={v=>setDraft(old=>replace(old,path,v))}/>)}
      </details>
      <details><summary>DNS</summary>
      {actualSections.filter(([path])=>path[0]==="dns").map(([path,title])=><GraphField referenceChoices={referenceChoices} key={path.join(".")} name={title} fieldKey={path.at(-1)} scope={path.join(".")} value={child(path)??(path.length===2?[]:{})} onChange={v=>setDraft(old=>replace(old,path,v))}/>)}
      </details>
      {[false,true].map(groups=><details key={String(groups)}>
        <summary>{groups?"Группы и стратегии":"Узлы и подключения"}</summary>
        {outbounds.map((item,index)=>isGroup(item)===groups&&<GraphField referenceChoices={referenceChoices} key={index} name={graphObject(item)?String(item.tag??"Без названия"):"Без названия"} fieldKey="outbounds" scope="outbounds" value={item} onChange={v=>replaceItem(["outbounds"],index,v)}/>)}
        <div className="row-actions" style={{flexWrap:"wrap"}}>{graphTemplates("outbounds").filter(t=>isGroup(t.value)===groups).map(t=><Button key={t.title} onClick={()=>setDraft(old=>replace(old,["outbounds"],[...outbounds,t.value]))}>+ {graphChoiceLabel("type",t.title)}</Button>)}</div>
      </details>)}
      {actualSections.filter(([path])=>path[0]!=="outbounds"&&path[0]!=="dns"&&(path[0]!=="route"||path.at(-1)==="rule_set")).map(([path,title])=><GraphField referenceChoices={referenceChoices} key={path.join(".")} name={title} fieldKey={path.at(-1)} scope={path.join(".")} value={child(path)??(["rules","rule_set","servers","outbounds","endpoints","inbounds","http_clients"].includes(path.at(-1)??"")?[]:{})} onChange={v=>setDraft(old=>replace(old,path,v))}/>)}
      <GraphField referenceChoices={referenceChoices} name="Экспертный редактор — все поля" scope="" value={draft} onChange={setDraft}/>
      <div className="row-actions">
        <Button disabled={!changed||saving||stale} onClick={()=>{setSaving(true);void onCommit(draft).catch(showError).finally(()=>setSaving(false));}}>Проверить и сохранить настройки</Button>
        <Button disabled={!changed||saving} onClick={()=>{setLoadedJSON(preview.json);setDraft(latest);}}>Отменить изменения</Button>
      </div>
    </fieldset>
  </details>;
}

export function LocalGeneratorDialog({host,profile,onClose}:{host:DesktopHost;profile?:DesktopProfile;onClose:()=>void}){
  const migrating=profile?.type==="remote";
  const [recipe,setRecipe]=useState(()=>{
    const next=freshRecipe();
    if(migrating&&profile?.remoteUrl){
      try {
        const url=new URL(profile.remoteUrl);
        const flags=[...routing,...transport].map(([key])=>key).concat(["finalmask","torrent","tail","tail_vpn","diag_timeout","diag_log","diag_uk_ips","tol","test_tolerance","core"]);
        for(const key of flags){const value=url.searchParams.get(key);if(value!==null)next.query[key]=value;}
      }catch{/* Explicit provider URL still required. */}
    }
    return next;
  });
  const [draftId]=useState(()=>crypto.randomUUID());
  const [name,setName]=useState(profile?.name??"Локальный VPN");
  const [variableText,setVariableText]=useState(formatVariables(defaultVariables));
  const [autoUpdate,setAutoUpdate]=useState(profile?.autoUpdate??false);
  const [interval,setInterval]=useState(String(profile?.autoUpdateIntervalMinutes??60));
  const [busy,setBusy]=useState(false);
  const [loaded,setLoaded]=useState(!profile||migrating);
  const [preview,setPreview]=useState<DesktopGeneratorPreview|null>(null);
  const [catalog,setCatalog]=useState<DesktopGeneratorPreview|null>(null);
  const [category,setCategory]=useState("white");
  const [label,setLabel]=useState("");
  const [search,setSearch]=useState("");
  const [selectedRow,setSelectedRow]=useState("");
  const [showJSON,setShowJSON]=useState(false);
  const [dirty,setDirty]=useState(false);
  const [confirmClose,setConfirmClose]=useState(false);
  useEffect(()=>{
    let current=true;
    if(profile&&!migrating&&host.profiles.readGeneratorRecipe){
      host.profiles.readGeneratorRecipe(profile.id).then(result=>{
        if(!current)return;
        if(!result)throw Error("GENERATOR_RECIPE_MISSING");
        setRecipe(result);setVariableText(formatVariables(result.variables));setLoaded(true);
        if(host.profiles.previewGenerator){
          setBusy(true);
          void host.profiles.previewGenerator(result,profile.id,false,draftId,"generate",false).then(next=>{
            if(!current)return;
            setPreview(next);setCatalog(next);setRecipe(old=>({...old,policy:next.policy,archivedOverrides:next.archivedOverrides}));
          }).catch(showError).finally(()=>{if(current)setBusy(false);});
        }
      }).catch(showError);
    }
    return ()=>{current=false;};
  },[host,profile?.id,migrating]);
  const invalidate=()=>{setPreview(null);setShowJSON(false);setDirty(true);};
  const changeRecipe=(patch:Partial<DesktopGeneratorRecipe>)=>{invalidate();setRecipe(old=>({...old,...patch}));};
  const query=(key:string,value:string|undefined)=>{
    invalidate();setRecipe(old=>{const next={...old.query};if(value===undefined)delete next[key];else next[key]=value;if(key==="gmode"&&value!=="true")delete next.gemini_dns;return {...old,query:next};});
  };
  const setTail=(mode:string)=>{
    invalidate();setRecipe(old=>{const q:Record<string,string>={...old.query,tail:String(mode!=="off")};if(mode==="vpn")q.tail_vpn="true";else delete q.tail_vpn;return {...old,query:q};});
  };
  const policy=policyFrom(recipe.policy);
  const changePolicy=(next:Policy)=>changeRecipe({policy:next});
  const rules=category==="filters"?policy.filters:policy.criteria[category]??[];
  const saveRules=(next:Rule[])=>changePolicy(category==="filters"?{...policy,filters:next}:{...policy,criteria:{...policy.criteria,[category]:next}});
  const patchRule=(index:number,patch:Partial<Rule>)=>saveRules(rules.map((r,i)=>i===index?{...r,...patch}:r));
  const resetRules=()=>{if(category==="filters")saveRules([]);else{const criteria={...policy.criteria};delete criteria[category];changePolicy({...policy,criteria});}};
  const setManual=(id:string,key:keyof Manual,value:string)=>{
    const current={...policy.overrides[id]};
    if(key==="labels"){current.labels=value.split("|").map(x=>x.trim()).filter(Boolean);}
    else if(key==="excludedLabels"){current.excludedLabels=value.split("|").map(x=>x.trim()).filter(Boolean);}
    else if(key==="priority"){if(value==="")delete current.priority;else current.priority=Number(value);}
    else if(value==="auto")delete current[key];else current[key]=value==="yes";
    const overrides={...policy.overrides};
    if(Object.keys(current).length)overrides[id]=current;else delete overrides[id];
    changePolicy({...policy,overrides});
  };
  const generate=async(fresh:boolean,applyNow=false,inspect=false)=>{
    if(!host.profiles.previewGenerator||!loaded)return;
    setBusy(true);setPreview(null);setShowJSON(false);
    try{
      const normalized={...recipe,variables:parseVariables(variableText)};
      const result=await host.profiles.previewGenerator(normalized,profile?.id,fresh,draftId,inspect?"inspect":"generate",migrating);
      setRecipe(old=>({...old,policy:result.policy,archivedOverrides:result.archivedOverrides}));
      if(!inspect)setPreview(result);
      setCatalog(result);
      if(applyNow&&host.profiles.applyGenerator){
        await host.profiles.applyGenerator({ticket:result.ticket,name,id:profile?.id,migrate:migrating,start:true,autoUpdate,autoUpdateIntervalMinutes:Number(interval)});
        onClose();
      }
    }catch(error){showError(error);}finally{setBusy(false);}
  };
  const commitEffectiveGraph=async(draft:GraphValue)=>{
    if(!preview?.json||!host.profiles.previewGenerator||busy)throw Error("Сформируйте текущую конфигурацию");
    const baseline=JSON.parse(preview.baselineJSON??preview.json) as GraphValue;
    const edits=makeGraphEdits(baseline,draft);
    const nextPolicy={...recipe.policy};
    if(edits.length)nextPolicy.graphEdits=edits;else delete nextPolicy.graphEdits;
    setBusy(true);
    try{
      const normalized={...recipe,variables:parseVariables(variableText),policy:nextPolicy};
      const next=await host.profiles.previewGenerator(normalized,profile?.id,false,draftId,"generate",migrating);
      if(!next.json||!graphEqual(JSON.parse(next.json),draft))throw Error("Конфигурация источника или параметры платформы изменились. Перечитайте профиль.");
      setRecipe(old=>({...old,policy:next.policy,archivedOverrides:next.archivedOverrides}));setPreview(next);setCatalog(next);setDirty(true);
    }finally{setBusy(false);}
  };
  const apply=async(start:boolean)=>{
    if(!preview||!host.profiles.applyGenerator)return;
    setBusy(true);try{
      await host.profiles.applyGenerator({ticket:preview.ticket,name,id:profile?.id,migrate:migrating,start,autoUpdate,autoUpdateIntervalMinutes:Number(interval)});
      onClose();
    }catch(error){showError(error);}finally{setBusy(false);}
  };
  const close=()=>{if(busy)return;if(dirty)setConfirmClose(true);else onClose();};
  const flag=([key,label]:string[])=><div key={key} style={{opacity:key==="gemini_dns"&&recipe.query.gmode!=="true"?0.5:1}}>
    <Toggle label={label} value={recipe.query[key]==="true"} onChange={on=>{if(key!=="gemini_dns"||recipe.query.gmode==="true")query(key,String(on));}}/>
  </div>;
  const rows=(catalog?.catalog??[]).filter(r=>[r.displayName,r.name,r.server,r.protocol,r.transport,r.security,r.providerProfileName].some(x=>String(x??"").toLocaleLowerCase().includes(search.toLocaleLowerCase())));
  const selected=rows.find(r=>r.id===selectedRow);
  const valid=loaded&&recipe.source.trim()!==""&&name.trim()!==""&&!busy;
  return <Dialog onClose={close}>
    <h3>{migrating?"Перевод в локальный профиль":profile?"Параметры локального профиля":"Генератор JSON"}</h3>
    {migrating&&<p>Укажите прямой источник провайдера и проверьте параметры. Старый удалённый профиль будет заменён только после проверки и успешного применения; имя и идентификатор сохраняются.</p>}
    <div style={{maxHeight:"64vh",overflowY:"auto",paddingInlineEnd:6}}>
    <fieldset disabled={busy||!loaded} style={{border:0,padding:0,margin:0,minWidth:0}}>
      <Field label="Название профиля"><input className="input" value={name} onChange={e=>{setName(e.target.value);setDirty(true);}}/></Field>
      <Field label="Источник подписки">{select(recipe.sourceKind,v=>{setCatalog(null);changeRecipe({sourceKind:v as "url"|"paste",source:""});},[["url","HTTPS URL"],["paste","Вставленный текст"]])}</Field>
      {recipe.sourceKind==="url"?<Field label="Прямой URL провайдера"><input className="input" placeholder="https://" value={recipe.source} onChange={e=>{setCatalog(null);changeRecipe({source:e.target.value});}}/></Field>:<Field label="Подписка"><textarea className="input" rows={4} value={recipe.source} onChange={e=>{setCatalog(null);changeRecipe({source:e.target.value});}}/></Field>}
      <details open><summary>Маршрутизация и сети</summary>
        {routing.filter(([key])=>key!=="gmode"&&key!=="gemini_dns"&&key!=="cmode").map(flag)}
        <Toggle label="Динамический корпоративный DNS" value={/(^|\n)CORP_DNS_DYNAMIC=true(\n|$)/.test(variableText)} onChange={on=>{invalidate();setVariableText(old=>old.split(/\r?\n/).filter(l=>!/^\s*CORP_DNS_DYNAMIC\s*=/.test(l)).concat("CORP_DNS_DYNAMIC="+on).join("\n"));}}/>
        <Field label="Tailscale">{select(recipe.query.tail==="true"?(recipe.query.tail_vpn==="true"?"vpn":"direct"):"off",setTail,[["off","Выключен"],["direct","Напрямую"],["vpn","Через VPN"]])}</Field>
        <Toggle label="Торренты напрямую" value={recipe.query.torrent==="direct"} onChange={on=>query("torrent",on?"direct":undefined)}/>
      </details>
      {preview?.json?<EffectiveStudio preview={preview} onCommit={commitEffectiveGraph}/>:<p className="hint">Сформируйте конфигурацию, чтобы увидеть и редактировать все действующие настройки.</p>}
      <details><summary>Дополнительные политики прежних версий</summary><StudioEditor policy={policy} onChange={changePolicy} query={recipe.query} preview={preview??catalog}/></details>
      <details open><summary>Транспорт и устойчивость</summary>
        {transport.map(flag)}
        <Field label="FinalMask">{select(recipe.query.finalmask??"false",v=>query("finalmask",v),[["false","Выключен"],["true","Включён"],["extended","Extended"]])}</Field>
      </details>
      <details><summary>Дополнительно</summary>
        <p>Windows · sing-box LX. LocalDevVPN — только iOS.</p>
        <Field label="Диагностический таймаут">{select(recipe.query.diag_timeout??"2",v=>query("diag_timeout",v),[["2","2 с"],["6","6 с"]])}</Field>
        {flag(["diag_log","Диагностические логи"])}
        {flag(["diag_uk_ips","Тест IP Великобритании"])}
        <Field label="Переменные генератора и параметры Happ (KEY=VALUE)"><textarea className="input" rows={7} value={variableText} onChange={e=>{setVariableText(e.target.value);invalidate();}}/></Field>
      </details>
      <details><summary>Классификация и правила пулов</summary>
        <Field label="Раздел">{select(category,setCategory,[...categories,...Object.keys(policy.criteria).filter(k=>k.startsWith("label:")).map(k=>[k,k.slice(6)])])}</Field>
        <div className="row-actions"><input className="input" placeholder="Название новой метки" value={label} onChange={e=>setLabel(e.target.value)}/><Button disabled={!label.trim()} onClick={()=>{const k="label:"+label.trim();changePolicy({...policy,criteria:{...policy.criteria,[k]:policy.criteria[k]??[]}});setCategory(k);setLabel("");}}>Добавить метку</Button></div>
        {rules.map((rule,i)=><div key={rule.id??i} style={{borderBottom:"1px solid currentColor",padding:"6px 0"}}>
          {select(rule.field,v=>patchRule(i,{field:v,match:rule.match==="range"&&v!=="port"?"contains":rule.match}),category==="technical"?[["profileName","Профиль провайдера"]]:fields)}
          {select(rule.match,v=>patchRule(i,{match:v}),matches.filter(([k])=>k!=="range"||rule.field==="port"))}
          <input className="input" placeholder="Значение" value={rule.value} onChange={e=>patchRule(i,{value:e.target.value})}/>
          {["base","technical","filters"].includes(category)||category.startsWith("pool:")?select(rule.action,v=>patchRule(i,{action:v}),[["include","Включить"],["exclude","Исключить"]]):null}
          {category==="exclude"?select(rule.exclusionScope??"all",v=>patchRule(i,{exclusionScope:v}),[["all","Все"],["nonWhite","Кроме белых"],["nonRussia","Кроме России"]]):null}
          <Button onClick={()=>saveRules(rules.filter((_,j)=>j!==i))}>Удалить</Button>
        </div>)}
        <div className="row-actions"><Button onClick={()=>saveRules([...rules,makeRule(category)])}>Добавить правило</Button><Button onClick={resetRules}>По умолчанию</Button></div>
      </details>
      {recipe.sourceKind==="url"&&<details><summary>Автообновление</summary>
        <Toggle label="Автоматически обновлять подписку" value={autoUpdate} onChange={on=>{setAutoUpdate(on);setDirty(true);}}/>
        <Field label="Интервал, минут"><input className="input" type="number" min={15} max={1440} value={interval} onChange={e=>{setInterval(e.target.value);setDirty(true);}}/></Field>
      </details>}
      <div className="row-actions" style={{marginTop:8,flexWrap:"wrap"}}>
        <Button disabled={!valid} onClick={()=>void generate(false)}>Только сформировать JSON</Button>
        <Button disabled={!valid} onClick={()=>void generate(true,false,true)}>Загрузить / обновить источник</Button>
        <Button variant="primary" disabled={!valid} onClick={()=>void generate(false,true)}>Сформировать и запустить</Button>
      </div>
      {catalog&&<details open><summary>Подключения · {catalog.catalog.length}</summary>
        <input className="input" placeholder="Поиск по узлам" value={search} onChange={e=>setSearch(e.target.value)}/>
        <div style={{maxHeight:180,overflowY:"auto"}}>{rows.map(row=><button type="button" className="input" key={String(row.id)} onClick={()=>setSelectedRow(String(row.id))} style={{display:"block",width:"100%",textAlign:"start",marginBottom:2}}>
          {String(row.displayName??row.name??"")} · {row.white?"W ":""}{row.russia?"R ":""}{row.gemini?"G ":""}{row.claude?"C ":""}{row.catalogBase?"Основные ":""}{row.included?"✓":""} {String(row.reason??"")}
        </button>)}</div>
        {Object.keys(recipe.archivedOverrides??{}).length>0&&<p>Архив ручных назначений: {Object.keys(recipe.archivedOverrides??{}).length}. Возврат только при однозначном совпадении узла.</p>}
        <Button onClick={()=>changeRecipe({policy:{...policy,overrides:{}},archivedOverrides:{}})}>Сбросить ручные назначения</Button>
        {catalog.generationError&&<p>{friendlyGenerationError(catalog.generationError)}</p>}
        {selected&&<div>
          <strong>{String(selected.displayName??selected.name)}</strong>
          <p>{String(selected.protocol??"")} · {String(selected.transport??"")} · {String(selected.security??"")} · {String(selected.server??"")}:{String(selected.port??"")} · {String(selected.catalogFallbackRole??selected.fallbackRole??"")}</p>
          {(["enabled","white","russia","gemini","claude"] as const).map(key=><Field key={key} label={({enabled:"Использовать",white:"Белые",russia:"Россия",gemini:"Gemini",claude:"Claude"})[key]}>{select(policy.overrides[selectedRow]?.[key]===undefined?"auto":policy.overrides[selectedRow]?.[key]?"yes":"no",v=>setManual(selectedRow,key,v),[["auto","Автоматически"],["yes","Да"],["no","Нет"]])}</Field>)}
          <Field label="Метки (через |)"><input className="input" value={(policy.overrides[selectedRow]?.labels??[]).join("|")} onChange={e=>setManual(selectedRow,"labels",e.target.value)}/></Field>
          <Field label="Исключить метки (через |)"><input className="input" value={(policy.overrides[selectedRow]?.excludedLabels??[]).join("|")} onChange={e=>setManual(selectedRow,"excludedLabels",e.target.value)}/></Field>
          <Field label="Приоритет"><input className="input" type="number" value={policy.overrides[selectedRow]?.priority??""} onChange={e=>setManual(selectedRow,"priority",e.target.value)}/></Field>
          <details><summary>Паспорт подключения</summary><pre style={{whiteSpace:"pre-wrap",overflowWrap:"anywhere"}}>{String(selected.sourceJSON??"")}</pre><pre style={{whiteSpace:"pre-wrap",overflowWrap:"anywhere"}}>{String(selected.effectiveJSON??selected.normalizedJSON??"")}</pre></details>
        </div>}
      </details>}
      {preview&&<details open><summary>Результат · {preview.nodeCount} VLESS · {originLabel[preview.origin]??preview.origin}</summary>
        <div className="row-actions" style={{flexWrap:"wrap"}}>
          <Button onClick={()=>setShowJSON(!showJSON)}>{showJSON?"Скрыть JSON":"Посмотреть JSON"}</Button>
          <Button onClick={()=>void host.profiles.exportGenerator?.(preview.ticket).catch(showError)}>Экспортировать JSON</Button>
          <Button onClick={()=>void apply(false)}>Создать / обновить профиль</Button>
          <Button variant="primary" onClick={()=>void apply(true)}>Применить и запустить</Button>
        </div>
        {preview.json&&<GraphDiagnostics json={preview.json}/>}
        {showJSON&&<pre style={{maxHeight:240,overflow:"auto",whiteSpace:"pre-wrap",overflowWrap:"anywhere"}}>{preview.json}</pre>}
      </details>}
      {catalog&&!preview&&<p>Параметры изменились. Сформируйте JSON заново перед применением.</p>}
    </fieldset></div>
    <div className="row-actions dialog-actions"><Button disabled={busy} onClick={close}>{busy?"Выполняется…":"Закрыть"}</Button></div>
    {confirmClose&&<Dialog onClose={()=>setConfirmClose(false)}><h3>Отменить изменения?</h3><div className="row-actions dialog-actions"><Button onClick={()=>setConfirmClose(false)}>Продолжить</Button><Button variant="danger" onClick={onClose}>Выйти без изменений</Button></div></Dialog>}
  </Dialog>;
}
