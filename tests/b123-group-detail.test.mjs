import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { groupNeedsDetail, mergeGroupDetail } from "../overlays/dashboard/groupDetail.mjs";
const member = n => ({ tag: "node-" + n, urlTestDelay: n });
const full = { tag: "Strategy", type:"selector", itemsTotal:40, items:Array.from({length:40},(_,i)=>member(i)), selected:"node-0", isExpand:true, selectable:true };
const preview = { ...full, items:full.items.slice(0,10), selected:"node-5" };
test("LX60 preview is replaced by all forty members with current selection",()=>{
  assert.equal(groupNeedsDetail(preview),true);
  const merged=mergeGroupDetail(preview,full);
  assert.equal(merged.items.length,40);
  assert.equal(merged.selected,"node-5");
  assert.ok(merged.items.some(item=>item.tag==="node-39"));
  assert.equal(groupNeedsDetail(merged),false);
});
test("stale, duplicate or incomplete detail is rejected",()=>{
  for(const detail of [{...full,tag:"other"},{...full,itemsTotal:41},{...full,items:full.items.slice(0,10)},
    {...full,items:[...full.items.slice(1),member(40)]},{...full,items:[...full.items.slice(1),member(1)]}])
    assert.equal(mergeGroupDetail(preview,detail),preview);
});
test("group protobuf field IDs match LX60, not old dashboard wire contract",()=>{
  const text=readFileSync(new URL("../overlays/dashboard/started_service.proto",import.meta.url),"utf8");
  const group=text.match(/message Group \{([\s\S]*?)\n\}/)[1];
  for(const [field,id] of Object.entries({tolerance:9,hold:10,interval_seconds:11,check_running:12,check_forced:13,check_urgent:14,last_check_time:15,items_total:16,pool_size:17,last_switch_reason:18}))
    assert.match(group,new RegExp("\\b"+field+"\\s*=\\s*"+id+";"));
  assert.match(text,/rpc GetGroup\(GetGroupRequest\) returns \(Group\)/);
  if(process.env.CORE_PROTO_PATH){
    const canonical=readFileSync(process.env.CORE_PROTO_PATH,"utf8").replace(/\r\n/g,"\n");
    assert.equal(text.replace(/\r\n/g,"\n"),canonical);
  }
});
