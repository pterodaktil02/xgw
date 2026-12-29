'use strict';
const fs=require('fs'),assert=require('assert');
const html=fs.readFileSync('web/index.html','utf8'),js=fs.readFileSync('web/app.js','utf8');
assert(html.includes('XGW 0.9.4 Beta'));
for (const tab of ['access','updates']){
  assert(html.includes('data-tab="'+tab+'"'));
  assert(html.includes('section id="'+tab+'"'));
}
assert(!html.includes('button id="access"'));
assert(html.indexOf('Забыли пароль?')<html.indexOf('id="app"'));
assert(js.includes('/api/traffic?period='));
assert(js.includes('state.resume_command'));
assert(js.includes('state.cleanup_command'));
assert(js.includes('Новая версия проверена?'));
assert(js.includes("api('/api/updates')"));
assert(js.includes('access-workflow'));
assert(js.includes('passwordPanel()'));
assert(!js.includes('passwordDialog()'));
assert(js.includes('commandBox.hidden=false'));
assert(js.includes("btn('Применить Xray',()=>build('xray')"));
console.log('Beta navigation, statistics and update controls OK');
// Layout is intentionally distinct from the original inspiration. Keep the
// existing navigation contract and a single accessible active tab.
const tabs=['overview','lan','servers','routing','geo','releases','access','updates'];
assert(html.includes('<header class="masthead">'));
assert(!html.includes('class="sidebar"'));
for(const tab of tabs)assert(html.includes('data-tab="'+tab+'"')&&html.includes('section id="'+tab+'"'));
assert.strictEqual((html.match(/aria-current="page"/g)||[]).length,1);
const vm=require('vm');
const elements={};
for(const id of [...tabs,'page-title','page-desc','build-top','page-action','reload'])elements[id]={};
const buttons=tabs.map(tab=>({
  dataset:{tab},attributes:{},classList:{toggle(_,value){this.active=value}},
  setAttribute(name,value){this.attributes[name]=value},
  removeAttribute(name){delete this.attributes[name]}
}));
elements.nav={querySelectorAll:()=>buttons};
const labels=Object.fromEntries(tabs.map(tab=>[tab,[tab,tab]]));
const ctx={state:{},labels,$:id=>elements[id]};
for(const tab of tabs)ctx[tab]=()=>{};
vm.createContext(ctx);
vm.runInContext(js.slice(js.indexOf('function render(){'),js.indexOf('const modes=')),ctx);
for(const tab of tabs){
  ctx.tab=tab;ctx.render();
  assert.strictEqual(elements['page-title'].textContent,tab);
  assert.deepStrictEqual(buttons.filter(b=>b.attributes['aria-current']==='page').map(b=>b.dataset.tab),[tab]);
  for(const key of tabs)assert.strictEqual(elements[key].hidden,key!==tab);
}
console.log('Independent masthead and all eight navigation states OK');
