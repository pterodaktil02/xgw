// Dependency-free browser logic test: mock only the DOM and HTTP boundary.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
class E{
  constructor(tag,props={},...children){this.tag=tag;Object.assign(this,props);this.children=children.flat(Infinity).filter(x=>x!=null);this.value=props.value||'';this.isConnected=true;this.disabled=!!props.disabled;this.open=false;this.events={}}
  append(...x){this.children.push(...x.flat(Infinity).filter(v=>v!=null))}
  replaceChildren(...x){for(const c of this.children)if(c instanceof E)c.isConnected=false;this.children=x.flat(Infinity).filter(v=>v!=null)}
  addEventListener(name,fn){this.events[name]=fn}
  showModal(){this.open=true}
  close(){this.open=false;this.events.close?.()}
  remove(){}
  querySelectorAll(tag){return collect(this,n=>n.tag===tag)}
  get textContent(){return this.children.map(c=>c instanceof E?c.textContent:String(c)).join('')}
}
function collect(n,p){if(!(n instanceof E))return [];return [...(p(n)?[n]:[]),...n.children.flatMap(c=>collect(c,p))]}
let modal,requested=[],server={
  mode:'tproxy',confirmed:null,router_transaction:null,router_target:{lan_interface:'bridge',container_bridge:'bridge-xgw',container_name:'xgw-pilot'},
  router_commands:{bootstrap_check:'read only',bootstrap:'install __XGW_IP__',bootstrap_verify:'verify',disable:'disable'},
  policy:{service:{mode:'off',clients:[]},local_bypass:[],profiles:[]},
  sources:[{name:'test',type:'HTTPS',cached:true,selected_count:2,nodes:[]}],geo:{core_ready:true},job:{state:'ready'},
  active:{nodes:[{},{}]},has_active_policy:true
};
const release='release-'+'a'.repeat(32);
async function api(path,body){
  requested.push([path,body]);
  if(path==='/api/state')return structuredClone(server);
  if(path==='/api/policy'){server.policy=structuredClone(body.policy);return {}}
  if(path==='/api/router/plan'){server.router_candidate={release,generation:'gen',files:['router-policy.rsc'],service:server.policy.service};return server.router_candidate}
  if(path==='/api/router/begin'){server.router_transaction={release,phase:'started'};return {}}
  if(path==='/api/router/prepared'){server.router_transaction.phase='ready';return {}}
  if(path==='/api/router/confirm'){server.confirmed='gen';server.confirmed_service=server.policy.service;server.router_transaction=null;server.router_status={gate_enabled:false,clients:[]};return {}}
  throw Error(path);
}
const c={state:structuredClone(server),draft:structuredClone(server.policy),dirty:false,tab:'overview',modes:{off:'Выключен',selected:'Выбранные устройства',all:'Весь LAN'},api,structuredClone,confirm:()=>true,
  el:(...a)=>new E(...a),btn:(t,fn,cls,disabled)=>new E('button',{fn,disabled},t),textArea:(id,v)=>new E('textarea',{id,value:v}),valueInput:(id,v)=>new E('input',{id,value:v}),select:(id,opts,v)=>new E('select',{id,value:v}),field:(l,i)=>new E('label',{},l,i),fact:(k,v)=>new E('div',{},k,v),date:()=>'',cleanLines:s=>s.split('\n'),load:async()=>{},render:()=>{},
  document:{body:{append:d=>modal=d}},navigator:{clipboard:{writeText:async()=>{}}},fetch:async(url)=>({ok:true,text:async()=>url}),setTimeout,Promise};
vm.createContext(c);
let app=fs.readFileSync(require('node:path').join(__dirname,'../web/app.js'),'utf8');
vm.runInContext(app.slice(app.indexOf('let wizardDialog=null;'),app.indexOf('// The device picker'))+';maybeStartWizard();',c);
const find=p=>collect(modal,p)[0];
const byId=id=>find(e=>e.id===id);
const click=async title=>{const b=find(e=>e.tag==='button'&&e.textContent===title);assert(b,title);assert(!b.disabled,title+' disabled');await b.fn();await new Promise(r=>setImmediate(r));};
const boot=(n,kind)=>'XGW-BOOTSTRAP-STEP|'+n+'\nXGW-BOOTSTRAP|'+kind+'\nXGW-BOOTSTRAP-END';
const report=n=>'XGW-STATUS|true\nXGW-END\nXGW-WIZARD|'+release+'|'+n+'|OK\nXGW-WIZARD-END';
(async()=>{
  assert.equal(byId('wizard-command').value,'read only');
  byId('wizard-report').value=boot(1,'EMPTY');await click('Проверить и продолжить');
  assert.equal(byId('wizard-command').value,'install 172.31.255.2');
  byId('wizard-report').value=boot(2,'READY');await click('Проверить и продолжить');
  await click('Продолжить с этим пулом');
  await click('Сохранить и подготовить план');
  assert(byId('wizard-command').value.endsWith('wizard-disable.rsc'));
  byId('wizard-report').value=report(5);await click('Проверить и продолжить');
  assert(byId('wizard-command').value.endsWith('wizard-policy.rsc'));
  byId('wizard-report').value=report(5);await click('Проверить и продолжить'); // stale report must not advance
  assert(byId('wizard-command').value.endsWith('wizard-policy.rsc'));
  byId('wizard-report').value=report(6);await click('Проверить и продолжить');
  assert(byId('wizard-command').value.endsWith('wizard-enable.rsc'));
  byId('wizard-report').value=report(8);await click('Проверить и продолжить');
  assert(byId('wizard-command').value.endsWith('wizard-status.rsc'));
  byId('wizard-report').value=report(9);await click('Проверить и завершить'); // unchecked traffic test
  assert(!requested.some(x=>x[0]==='/api/router/confirm'));
  find(e=>e.tag==='input'&&e.type==='checkbox').checked=true;
  await click('Проверить и завершить');
  assert(modal.textContent.includes('Настройка завершена'));
  assert(modal.textContent.includes('Следующие шаги'));
  assert(modal.textContent.includes('Фильтры и выбор'));
  assert(find(e=>e.tag==='button'&&e.textContent==='Проверить подписки'));
  await click('Настроить маршрутизацию');
  assert.equal(c.tab,'routing');
  assert.equal(modal.open,false);
  assert.equal(server.confirmed,'gen');
  assert(modal.textContent.includes('намеренно выключено'));
  console.log('Wizard UI: 9-step flow and report guards OK');
})().catch(e=>{console.error(e);process.exitCode=1;});
