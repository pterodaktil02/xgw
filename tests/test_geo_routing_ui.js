const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const src=fs.readFileSync(require('node:path').join(__dirname,'../web/app.js'),'utf8');
const ctx={cleanLines:s=>s.split(/\r?\n/).map(x=>x.trim()).filter(Boolean)};
vm.createContext(ctx);
vm.runInContext(src.slice(src.indexOf('function reorderRule('),src.indexOf('function routing(){')),ctx);
const reorder=(from,to,after)=>{
  ctx.list=['a','b','c','d'];
  const changed=vm.runInContext('reorderRule(list,'+from+','+to+','+after+')',ctx);
  return [changed,ctx.list];
};
assert.deepEqual(reorder(0,2,true),[true,['b','c','a','d']]);
assert.deepEqual(reorder(3,0,false),[true,['d','a','b','c']]);
assert.deepEqual(reorder(0,1,false),[false,['a','b','c','d']]);
assert.deepEqual(reorder(1,0,true),[false,['a','b','c','d']]);
assert.deepEqual(reorder(-1,0,false),[false,['a','b','c','d']]);
ctx.input={value:'domain:example.org\n geosite:ABC'};
assert.equal(vm.runInContext("insertGeoSelector(input,'geosite','abc')",ctx),false);
assert.equal(vm.runInContext("insertGeoSelector(input,'geosite','ads@cn')",ctx),true);
assert.equal(ctx.input.value,'domain:example.org\ngeosite:ABC\ngeosite:ads@cn');
assert.equal(vm.runInContext("geoSelector('ext:geoip.dat:!RU','geoip')",ctx),'!RU');
assert.equal(vm.runInContext("geoSelector('domain:example.org','geosite')",ctx),null);
const html=fs.readFileSync(require('node:path').join(__dirname,'../web/index.html'),'utf8');
assert(html.includes('id="rule-geosite"'));
assert(html.includes('id="rule-geoip"'));
assert(src.includes("row.addEventListener('drop'"));
console.log('Geo rule selection, deduplication and reorder semantics OK');

// Run the actual dialog controller against a small DOM/API harness.
class Elem{
  constructor(tag,props={},children=[]){this.tag=tag;Object.assign(this,props);this.children=[];this.events={};this.append(...children)}
  append(...children){this.children.push(...children.flat(Infinity).filter(x=>x!=null))}
  replaceChildren(...children){this.children=[];this.append(...children)}
  addEventListener(name,fn){this.events[name]=fn}
  showModal(){this.open=true}
  close(){this.open=false;this.events.close?.()}
  remove(){this.removed=true}
  querySelectorAll(tag){return descendants(this).filter(x=>x.tag===tag)}
}
function descendants(e){return e.children.flatMap(x=>x instanceof Elem?[x,...descendants(x)]:[])}
function label(e){return e.children.filter(x=>typeof x==='string').join('')}
const dom=new Map([['rule-dialog',{open:true}],['rule-domain',{value:'domain:test.org'}],['rule-geosite-links',new Elem('div')]]);
const docBody=new Elem('body'),sent=[];
let generation='v1';
Object.assign(ctx,{
  csrf:'fixture',$:id=>dom.get(id),document:{body:docBody},
  el:(tag,props,...children)=>new Elem(tag,props,children),
  btn:(text,on,cls='secondary',disabled=false)=>new Elem('button',{on,class:cls,disabled},[text]),
  field:(text,input)=>new Elem('label',{},[text,input]),
  date:v=>String(v),setInterval:fn=>{ctx.tick=fn;return 1},clearInterval:()=>{},
  api:async(path,body)=>{
    assert.equal(path,'/api/geo/browse');sent.push(body);
    if(body.action==='version'){
      if(body.version&&body.version!==generation)throw Error('changed');
      return {version:generation};
    }
    const meta={generation:'builtin',version:generation,total:1,offset:body.offset,limit:body.limit};
    if(body.action==='records')return {...meta,category:{code:body.category,count:1},attributes:[],
      items:[{type:'domain',value:'example.org',attributes:[]}]};
    return {...meta,items:[{code:'example',count:1,reverse:false}]};
  }
});
const settle=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
  vm.runInContext("openGeoPicker('geosite')",ctx);
  await settle();
  const d=docBody.children[0];
  const click=text=>descendants(d).find(e=>e.tag==='button'&&label(e)===text).on();
  click('example');
  await settle();
  assert(descendants(d).some(e=>label(e)==='example.org'));
  assert.equal(dom.get('rule-domain').value,'domain:test.org');
  // Change generation while the dialog is open, then refresh automatically.
  generation='v2';
  await ctx.tick();await settle();
  assert(sent.some(x=>x.action==='version'));
  assert.equal(sent.at(-1).action,'records');
  await click('Добавить в правило');await settle();
  assert.equal(dom.get('rule-domain').value,'domain:test.org\ngeosite:example');
  assert(d.removed);
  assert(sent.every(x=>x.kind==='geosite'));
  assert.equal(sent.at(-1).version,'v2');
  console.log('Geo picker: category contents, live generation refresh, draft-only insert OK');
})().catch(err=>{console.error(err);process.exitCode=1});
