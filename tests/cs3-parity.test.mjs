import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {emptyDocument,compileDocument,prepareCandidate} from '../ConfigStudio3/compiler.mjs';
test('exact canonical Apple compiler and template bytes',()=>{
 for(const path of ['ConfigStudio3/compiler.mjs','ConfigStudio3/templates/example.json']){
   assert.deepEqual(fs.readFileSync(new URL('../'+path,import.meta.url)),fs.readFileSync(new URL('../apple-reference/'+path,import.meta.url)));
 }
});
test('native Windows node: explicit empty and template compilation, no implicit policies',async()=>{
 const empty=emptyDocument();assert.deepEqual(compileDocument(empty),empty.graph);
 const doc=JSON.parse(fs.readFileSync(new URL('../ConfigStudio3/templates/example.json',import.meta.url)));
 const snapshots={provider:[{id:'a',name:'Base',node:{type:'vless',server:'a.example.net',server_port:443,uuid:'11111111-1111-4111-8111-111111111111'}}]};
 const graph=compileDocument(doc,snapshots);
 assert.equal(graph.route.final,'choice');assert.deepEqual(graph.outbounds[1].outbounds,['node-a']);
 assert.deepEqual(graph.route.rules,[]);
 await assert.rejects(prepareCandidate(doc,snapshots,async()=>false),/CS3_CORE_REJECTED/);
});
