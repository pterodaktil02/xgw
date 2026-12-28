const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const nodes=new Map();
for(const id of ['policy-status-routing','policy-apply-routing','build-top'])nodes.set(id,{replaceChildren(...args){this.children=args}});
const id='a'.repeat(32);
const server={job:{state:'idle'},operations:{}};
const ctx={state:structuredClone(server),draft:{rules:[{out:'direct'}]},dirty:true,csrf:'test',tab:'routing',
  $:id=>nodes.get(id),structuredClone,api:async(path,body)=>{
    if(path==='/api/policy'){server.job={state:'building'};server.operations[id]={state:'building',scope:'routing',message:'Проверка Xray'};return {operation_id:id}}
    if(path==='/api/state')return structuredClone(server);
    throw Error(path);
  },el:(tag,props,...children)=>({tag,props,children}),pill:(title,kind)=>({title,kind}),message:()=>{},load:async()=>{}};
vm.createContext(ctx);
const s=fs.readFileSync(require('node:path').join(__dirname,'../web/app.js'),'utf8');
vm.runInContext(s.slice(s.indexOf('const policyFeedback={}'),s.indexOf('function downloadJSON')),ctx);
(async()=>{
  await vm.runInContext("saveDraft(true,'routing')",ctx);
  assert(nodes.get('policy-apply-routing').disabled);
  assert(nodes.get('policy-status-routing').className.includes('pending'));
  ctx.draft.rules.push({out:'proxy'});ctx.dirty=true;
  server.job={state:'ready'};
  server.operations[id]={state:'ready',scope:'routing',message:'Конфигурация применена.',applied:true};
  await vm.runInContext('pollPolicyOperations()',ctx);
  assert(!nodes.get('policy-apply-routing').disabled);
  assert(nodes.get('policy-status-routing').className.includes('success'));
  assert.equal(ctx.draft.rules.length,2);
  assert(ctx.dirty);
  // A later refresh must not replace the completed result.
  server.job={state:'building',kind:'sources'};
  await vm.runInContext('pollPolicyOperations(true)',ctx);
  assert(nodes.get('policy-status-routing').className.includes('success'));
  // Candidate validated, but not applied, is a warning instead of success.
  server.job={state:'ready'};
  server.operations[id]={state:'ready',scope:'routing',applied:false,message:'Не применён'};
  await vm.runInContext('pollPolicyOperations(true)',ctx);
  assert(nodes.get('policy-status-routing').className.includes('warn'));
  server.operations[id]={state:'failed',scope:'routing',message:'Конфигурация отклонена'};
  await vm.runInContext('pollPolicyOperations(true)',ctx);
  assert(nodes.get('policy-status-routing').className.includes('error'));
  console.log('Policy feedback: pending, applied, warning, failure, draft retention OK');
})().catch(err=>{console.error(err);process.exitCode=1;});
