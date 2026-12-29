'use strict';
const fs=require('fs'),assert=require('assert');
const html=fs.readFileSync('web/index.html','utf8'),js=fs.readFileSync('web/app.js','utf8');
assert(html.includes('XGW 0.9.3 Beta'));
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
