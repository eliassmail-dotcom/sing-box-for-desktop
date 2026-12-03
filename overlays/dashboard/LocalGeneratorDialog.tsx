import { useEffect, useState } from "react";
import type { DesktopHost, DesktopProfile, DesktopGeneratorRecipe, DesktopGeneratorPreview } from "../app/desktop";
import { showError } from "../app/errorStore";
import { Button, Dialog, Field, Toggle } from "../components/ui";

type Rule={id:string;field:string;match:string;action:string;value:string;exclusionScope?:string};
type Manual={enabled?:boolean;white?:boolean;russia?:boolean;gemini?:boolean;labels?:string[];excludedLabels?:string[];priority?:number};
type Policy=Record<string,unknown>&{criteria:Record<string,Rule[]>;filters:Rule[];overrides:Record<string,Manual>};
const defaultVariables={EXCLUDED_NODE_NAME_PARTS:"Россия",WHITELIST_NODE_NAME_PARTS:"белый",RUSSIA_CHAIN_NODE_NAME_PARTS:"Россия",GEMINI_NODES:"Gemini"};
const freshRecipe=():DesktopGeneratorRecipe=>({sourceKind:"url",source:"",query:{white:"true",platform:"windows"},variables:defaultVariables,policy:{criteria:{},filters:[],overrides:{}}});
const policyFrom=(value:Record<string,unknown>):Policy=>({...value,criteria:(value.criteria??{}) as Policy["criteria"],filters:(value.filters??[]) as Rule[],overrides:(value.overrides??{}) as Policy["overrides"]});
const fields=[["name","Название"],["connectionName","Подключение"],["profileName","Профиль провайдера"],["protocol","Протокол"],["transport","Транспорт"],["security","Защита"],["server","Сервер"],["sni","SNI"],["port","Порт"]];
const matches=[["contains","Содержит"],["exact","Равно"],["prefix","Начинается с"],["suffix","Заканчивается на"],["regex","Regex"],["range","Диапазон"]];
const categories=[["white","Белые"],["russia","Россия"],["gemini","Gemini"],["exclude","Исключения"],["base","Основные"],["pool:base","Пул Основные"],["pool:white","Пул Белые"],["pool:russia","Пул Россия"],["pool:gemini","Пул Gemini"],["technical","Служебные профили"],["filters","Общие фильтры"]];
const routing=[["white","Белые списки"],["ruchain","Цепочки через Россию"],["gmode","Google / Gemini"],["gemini_dns","Отдельный DNS Gemini"],["corp","Корпоративный VPN"],["corp_demo","Demo VPN"]];
const transport=[["ip_race","IP Race"],["direct_frag","Direct Fragment"],["hybrid_check","Hybrid Check"],["sniff_guard","Sniff Guard"],["dedup","Дедупликация"],["fallback","Резервирование провайдера"],["no_xhttp","Исключить XHTTP"],["int","Прерывать соединения при переключении"]];
const select=(value:string,onChange:(v:string)=>void,items:string[][],disabled=false)=><select className="input" value={value} disabled={disabled} onChange={e=>onChange(e.target.value)}>{items.map(([v,label])=><option key={v} value={v}>{label}</option>)}</select>;
const formatVariables=(variables:Record<string,string>)=>Object.entries(variables).map(([k,v])=>k+"="+v).join("\n");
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
        {routing.map(flag)}
        <Toggle label="Динамический корпоративный DNS" value={/(^|\n)CORP_DNS_DYNAMIC=true(\n|$)/.test(variableText)} onChange={on=>{invalidate();setVariableText(old=>old.split(/\r?\n/).filter(l=>!/^\s*CORP_DNS_DYNAMIC\s*=/.test(l)).concat("CORP_DNS_DYNAMIC="+on).join("\n"));}}/>
        <Field label="Tailscale">{select(recipe.query.tail==="true"?(recipe.query.tail_vpn==="true"?"vpn":"direct"):"off",setTail,[["off","Выключен"],["direct","Напрямую"],["vpn","Через VPN"]])}</Field>
        <Toggle label="Торренты напрямую" value={recipe.query.torrent==="direct"} onChange={on=>query("torrent",on?"direct":undefined)}/>
      </details>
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
          {String(row.displayName??row.name??"")} · {row.white?"W ":""}{row.russia?"R ":""}{row.gemini?"G ":""}{row.catalogBase?"Основные ":""}{row.included?"✓":""} {String(row.reason??"")}
        </button>)}</div>
        {Object.keys(recipe.archivedOverrides??{}).length>0&&<p>Архив ручных назначений: {Object.keys(recipe.archivedOverrides??{}).length}. Возврат только при однозначном совпадении узла.</p>}
        <Button onClick={()=>changeRecipe({policy:{...policy,overrides:{}},archivedOverrides:{}})}>Сбросить ручные назначения</Button>
        {catalog.generationError&&<p>{catalog.generationError}</p>}
        {selected&&<div>
          <strong>{String(selected.displayName??selected.name)}</strong>
          <p>{String(selected.protocol??"")} · {String(selected.transport??"")} · {String(selected.security??"")} · {String(selected.server??"")}:{String(selected.port??"")} · {String(selected.catalogFallbackRole??selected.fallbackRole??"")}</p>
          {(["enabled","white","russia","gemini"] as const).map(key=><Field key={key} label={({enabled:"Использовать",white:"Белые",russia:"Россия",gemini:"Gemini"})[key]}>{select(policy.overrides[selectedRow]?.[key]===undefined?"auto":policy.overrides[selectedRow]?.[key]?"yes":"no",v=>setManual(selectedRow,key,v),[["auto","Автоматически"],["yes","Да"],["no","Нет"]])}</Field>)}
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
        {showJSON&&<pre style={{maxHeight:240,overflow:"auto",whiteSpace:"pre-wrap",overflowWrap:"anywhere"}}>{preview.json}</pre>}
      </details>}
      {catalog&&!preview&&<p>Параметры изменились. Сформируйте JSON заново перед применением.</p>}
    </fieldset></div>
    <div className="row-actions dialog-actions"><Button disabled={busy} onClick={close}>{busy?"Выполняется…":"Закрыть"}</Button></div>
    {confirmClose&&<Dialog onClose={()=>setConfirmClose(false)}><h3>Отменить изменения?</h3><div className="row-actions dialog-actions"><Button onClick={()=>setConfirmClose(false)}>Продолжить</Button><Button variant="danger" onClick={onClose}>Выйти без изменений</Button></div></Dialog>}
  </Dialog>;
}
