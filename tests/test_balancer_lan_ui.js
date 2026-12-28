const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const source=fs.readFileSync(require('node:path').join(__dirname,'../web/app.js'),'utf8');
const html=fs.readFileSync(require('node:path').join(__dirname,'../web/index.html'),'utf8');
const root={replaceChildren(...children){this.children=children}};
const item=(tag,delay)=>({tag,name:tag,protocol:'vless',observation:{status:'up',delay_ms:delay}});
const ctx={$:()=>root,el:(tag,props,...children)=>({tag,props,children,append(...args){this.children.push(...args)}}),pill:(title,kind)=>({title,kind}),btn:()=>null,
  matchName:s=>s.toLowerCase(),date:x=>x||'—',names:{direct:'WAN',block:'Блокировка'},
  state:{active:{nodes:[item('node-1',20),item('node-2',120)],strategy:'leastLoad',file_matches_core:true,balancer_selection:{tags:['node-2'],override:null}},sources:[],job:{state:'idle'},active_sources_match:true}};
vm.createContext(ctx);
vm.runInContext(source.slice(source.indexOf('const strategyNames='),source.indexOf('async function refreshOutbounds')),ctx);
vm.runInContext('drawOutbounds()',ctx);
let out=JSON.stringify(root.children);
assert(out.indexOf('node-2')<out.indexOf('node-1'),'selected node goes first, not fastest');
assert(out.includes('Выбран'));
ctx.state.active.balancer_selection=null;
vm.runInContext('drawOutbounds()',ctx);
assert(!JSON.stringify(root.children).includes('Выбран'));
ctx.state.active.balancer_selection={tags:['node-1','node-2'],override:null};
ctx.state.active.strategy='roundRobin';
vm.runInContext('drawOutbounds()',ctx);
assert(JSON.stringify(root.children).includes('Кандидат'));
assert(html.includes('data-tab="lan"'));
assert(html.includes('id="lan"'));
assert(source.includes("function lan(){ $('lan').replaceChildren(servicePanel()); }"));
assert(!source.slice(source.indexOf('function overview(){'),source.indexOf('async function revealSource')).includes('servicePanel()'));
console.log('LAN navigation and real balancer selection UI OK');
