'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const root=require('node:path').join(__dirname,'..');
const src=fs.readFileSync(root+'/web/app.js','utf8'),html=fs.readFileSync(root+'/web/index.html','utf8');
const protocols=['http','tls','quic','bittorrent'];
const dom=new Map();
const events={};
function element(id){
  if(!dom.has(id))dom.set(id,{value:'',checked:false,addEventListener:(name,fn)=>{events[id+':'+name]=fn;},showModal(){this.open=true;},close(){this.open=false;}});
  return dom.get(id);
}
const ctx={$:element,cleanLines:s=>s.split(/\r?\n/).map(x=>x.trim()).filter(Boolean),
  geoRuleLinks(){},geoRuleInput:()=>element('dummy'),rules:()=>ctx.list,list:[],profile:-1,editing:-1,
  change(){ctx.changed++;},changed:0,alert:msg=>{throw Error(msg);}};
vm.createContext(ctx);
vm.runInContext(src.slice(src.indexOf('const ruleProtocols='),src.indexOf('const catalog=')),ctx);
vm.runInContext(src.slice(src.indexOf('function editRule('),src.indexOf('const policyFeedback=')),ctx);
for(const p of protocols)assert(html.includes('id="rule-protocol-'+p+'"'));
const edit=i=>vm.runInContext('editRule('+i+')',ctx);
const submit=()=>events['rule-form:submit']({preventDefault(){}});
const json=value=>JSON.parse(JSON.stringify(value));
edit(-1);element('rule-protocol-bittorrent').checked=true;element('rule-out').value='block';submit();
assert.deepEqual(json(ctx.list),[{out:'block',enabled:true,comment:'',protocol:['bittorrent']}]);
edit(0);assert.equal(element('rule-protocol-bittorrent').checked,true);
element('rule-protocol-bittorrent').checked=false;element('rule-protocol-http').checked=true;element('rule-protocol-tls').checked=true;
element('rule-port').value='443';submit();
assert.deepEqual(json(ctx.list[0].protocol),['http','tls']);assert.equal(ctx.list[0].port,'443');
edit(-1);assert(protocols.every(p=>!element('rule-protocol-'+p).checked));
assert.throws(submit,/Укажите хотя бы одно условие/);
ctx.profile=0;edit(-1);element('rule-protocol-bittorrent').checked=true;element('rule-source').value='192.0.2.1';submit();
assert.equal(ctx.list[1].sourceIP,undefined);
assert.equal(ctx.list[1].protocol[0],'bittorrent');
assert.deepEqual(json(vm.runInContext('bitTorrentBlockRule()',ctx)),{protocol:['bittorrent'],out:'block',enabled:true,comment:'BitTorrent'});
assert(src.includes('rules:[bitTorrentBlockRule()]'));
assert(src.includes('rules().unshift(bitTorrentBlockRule())'));
console.log('Protocol-only rules, multi-selection, editing, new profiles and BitTorrent preset OK');
