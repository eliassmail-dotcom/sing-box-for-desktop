import {execFileSync} from "node:child_process";
import {readFileSync,writeFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {resolve,dirname} from "node:path";
import {fileURLToPath} from "node:url";
const root=resolve(dirname(fileURLToPath(import.meta.url)),".."),dashboard=resolve(root,"dashboard"),overlay=resolve(root,"overlays/dashboard");
const manifest=JSON.parse(readFileSync(resolve(overlay,"manifest.json"),"utf8"));
const head=execFileSync("git",["-C",dashboard,"rev-parse","HEAD"],{encoding:"utf8"}).trim();
if(head!==manifest.dashboardCommit)throw Error("Dashboard revision changed: review xv overlay before building");
const blob=bytes=>createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex");
for(const file of manifest.files){
  const target=resolve(dashboard,file.path),next=readFileSync(resolve(overlay,file.overlay));
  if(file.baseBlob){
    const current=readFileSync(target);
    const base=execFileSync("git",["-C",dashboard,"show",head+":"+file.path]);
    const normalize=bytes=>bytes.toString("utf8").replace(/\r\n/g,"\n");
    if(blob(base)!==file.baseBlob)throw Error("Unexpected pinned dashboard blob: "+file.path);
    // Windows checkout may use CRLF. Only allow the pinned source or this exact overlay, ignoring line endings.
    if(normalize(current)!==normalize(next)&&normalize(current)!==normalize(base))throw Error("Unexpected dashboard source: "+file.path);
  }
  writeFileSync(target,next);
}
console.log("Applied xv local-generator overlay on pinned dashboard "+head);
