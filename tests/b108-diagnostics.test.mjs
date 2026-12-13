import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {stripTypeScriptTypes} from "node:module";
import vm from "node:vm";
const source=readFileSync(new URL("../overlays/dashboard/ConnectionsView.tsx",import.meta.url),"utf8");
const fn=source.slice(source.indexOf("function matchesSearch("),source.indexOf("const ConnectionRowView"));
const matches=vm.runInNewContext(stripTypeScriptTypes(fn,{mode:"strip"})+"\nmatchesSearch");
const row={closedAt:null,connection:{network:"tcp",inbound:"tun-in",inboundType:"tun",source:"192.0.2.1:123",destination:"[2001:db8::1]:443",domain:"Example.org",protocol:"tls",outbound:"Proxy",fromOutbound:"Auto",outboundType:"vless",rule:"domain_suffix",chainList:["Proxy","Auto"],ipVersion:6}};
test("B108 connection search uses all routing metadata and IPv6",()=>{for(const q of ["domain:example.org","NETWORK:TCP chain:auto","outbound:proxy","rule:domain","ip:6","state:active","[2001:db8::1]:443","protocol:TLS","inbound.type:tun"])assert.equal(matches(row,q),true,q);});
test("B108 search rejects empty and incorrect field values",()=>{for(const q of ["network:udp","ip:4","state:closed","domain:","network:tc","chain:missing","domain:example.org protocol:quic"])assert.equal(matches(row,q),false,q);assert.equal(matches({...row,closedAt:1},"state:closed"),true);});

test("B110 service presets remain explicit and use the accepted graph",()=>{
  const tools=readFileSync(new URL("../overlays/dashboard/ToolsView.tsx",import.meta.url),"utf8");
  for(const url of ["https://gemini.google.com/","https://chatgpt.com/","https://www.youtube.com/","https://web.telegram.org/","https://www.apple.com/"])assert.ok(tools.includes('value="'+url+'"'),url);
  assert.ok(tools.includes("if(e.target.value)setURL(e.target.value)"));
  assert.ok(tools.includes("link: validatedURL, depth, appDNS: true"));
});
