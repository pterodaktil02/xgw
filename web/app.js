'use strict';
const $=id=>document.getElementById(id);
let csrf='',state=null,draft=null,dirty=false,tab='overview',profile=-1,editing=-1;
const labels={overview:['Обзор','Трафик и состояние шлюза'],lan:['LAN','Устройства, режим обслуживания и RouterOS'],servers:['Серверы и подписки','Источники узлов и штатный балансировщик Xray'],routing:['Маршрутизация','Локальные исключения, профили и порядок правил'],geo:['Geo-базы','Источники, расписание и результат проверки'],releases:['Конфигурации','Независимые контуры Xray и RouterOS'],access:['Управление доступом','Пароль и доверенные сети'],updates:['Обновления','Версии шлюза и восстановление']};
const names={direct:'WAN',proxy:'Прокси',block:'Блокировка'};
const ruleProtocols=['http','tls','quic','bittorrent'];
function bitTorrentBlockRule(){return {protocol:['bittorrent'],out:'block',enabled:true,comment:'BitTorrent'}}
const catalog=[
 ['BitTorrent','protocol',['bittorrent']],
 ['Россия · IP','ip',['geoip:ru']],['Россия · домены','domain',['domain:ru','domain:xn--p1ai']],
 ['Госуслуги','domain',['domain:gosuslugi.ru','domain:nalog.gov.ru','domain:mos.ru']],
 ['Яндекс','domain',['domain:yandex.ru','domain:ya.ru','domain:yastatic.net','domain:yandex.net']],
 ['VK и Mail','domain',['domain:vk.com','domain:vk.ru','domain:mail.ru','domain:ok.ru']],
 ['Telegram','domain',['domain:telegram.org','domain:t.me','domain:telegra.ph']],
 ['YouTube','domain',['domain:youtube.com','domain:youtu.be','domain:googlevideo.com','domain:ytimg.com']],
 ['OpenAI','domain',['domain:openai.com','domain:chatgpt.com','domain:oaistatic.com','domain:oaiusercontent.com']],
 ['Anthropic','domain',['domain:anthropic.com','domain:claude.ai']],
 ['Cloudflare','domain',['geosite:cloudflare']],
 ['Instagram','domain',['domain:instagram.com','domain:cdninstagram.com']]
];
function el(tag,props={},...children){const e=document.createElement(tag);for(const[k,v]of Object.entries(props)){if(k==='class')e.className=v;else if(k==='on')e.addEventListener('click',v);else if(k==='text')e.textContent=v;else if(k==='checked'||k==='disabled')e[k]=v;else if(k==='value')e.value=v;else e.setAttribute(k,v)}for(const c of children.flat(Infinity)){if(c!==null&&c!==undefined)e.append(c instanceof Node?c:document.createTextNode(String(c)))}return e}
function btn(t,fn,cls='secondary',disabled=false){return el('button',{type:'button',class:cls,on:fn,disabled},t)}
function pill(t,cls=''){return el('span',{class:'pill '+cls},t)}
function fact(k,v){return el('div',{class:'fact'},el('span',{},k),el('span',{},v??'—'))}
function panel(title,body,action=null){return el('section',{class:'panel'},el('div',{class:'panel-title'},el('h2',{},title),action),body)}
function metric(label,value,sub){return el('div',{class:'panel metric'},el('div',{class:'label'},label),el('div',{class:'value'},value),el('div',{class:'muted'},sub))}
function field(label,input){return el('label',{},label,input)}
function valueInput(id,v,extra={}){return el('input',{id,value:v??'',...extra})}
function select(id,options,current){let e=el('select',{id});for(const [v,t] of options)e.append(el('option',{value:v},t));e.value=current??options[0][0];return e}
function outSelect(id,current){return select(id,Object.entries(names),current)}
function textArea(id,v,rows=3){return el('textarea',{id,rows,value:v??''})}
function cleanLines(s){return s.split(/\r?\n/).map(x=>x.trim()).filter(Boolean)}
function mib(n){return Number.isFinite(n)?(n/1048576).toFixed(1)+' МиБ':'—'}
function date(t){if(!t)return '—';try{return new Date(t).toLocaleString('ru-RU')}catch{return t}}
function message(t,kind=''){let e=$('message');e.className='notice '+kind;e.textContent=t;e.hidden=false}
function login(err=''){$('app').hidden=true;$('login').hidden=false;$('login-error').textContent=err;csrf=''}
async function api(path,body){let options={cache:'no-store',credentials:'same-origin'};if(body!==undefined){options.method='POST';options.headers={'Content-Type':'application/json','X-XGW-Request':'1','X-CSRF-Token':csrf};options.body=JSON.stringify(body)}let r=await fetch(path,options);let j=await r.json();if(!r.ok){if(r.status===401&&path!=='/api/login')login('Сеанс завершён');throw Error(j.error||'Ошибка запроса')}return j}
async function load(reset=false){state=await api('/api/state');if(!draft||reset||!dirty)draft=structuredClone(state.policy);$('side-status').replaceChildren(el('span',{class:'dot '+(state.geo.core_ready?'good':'bad')}),state.geo.core_ready?'Ядро готово':'Ядро недоступно');$('build-top').disabled=state.job.state==='building'||!!state.router_transaction;render()}
async function operation(fn,success){try{await fn();if(success)message(success);await load()}catch(e){message(e.message,'error')}}
function render(){if(!state)return;$('page-title').textContent=labels[tab][0];$('page-desc').textContent=labels[tab][1];for(const k of Object.keys(labels))$(k).hidden=k!==tab;for(const b of $('nav').querySelectorAll('button')){const active=b.dataset.tab===tab;b.classList.toggle('active',active);if(active)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')}$('build-top').hidden=!['servers','routing','releases'].includes(tab);$('page-action').hidden=tab!=='updates';$('page-action').textContent='Проверить обновления';$('reload').hidden=tab==='updates';({overview,lan,servers,routing,geo,releases,access,updates}[tab])()}
const modes={off:'Выключен',selected:'Выбранные устройства',all:'Весь LAN'};
function textDialog(title,content){
  const d=el('dialog',{},el('div',{class:'dialog-head'},el('h2',{},title)));
  const t=textArea('text-preview',content,12);t.readOnly=true;
  const copy=btn('Копировать',async()=>{try{await navigator.clipboard.writeText(t.value);copy.textContent='Скопировано'}catch{t.focus();t.select();copy.textContent='Нажмите Ctrl+C'}},'primary');
  d.append(t,el('div',{class:'actions right'},copy,btn('Закрыть',()=>d.close())));
  d.addEventListener('close',()=>d.remove(),{once:true});document.body.append(d);d.showModal();
}
function passwordPanel(){
  const current=valueInput('current-password','',{type:'password',name:'current-password',autocomplete:'current-password',required:''});
  const next=valueInput('new-password','',{type:'password',name:'new-password',autocomplete:'new-password',minlength:8,maxlength:256,required:''});
  const repeat=valueInput('repeat-password','',{type:'password',name:'repeat-password',autocomplete:'new-password',minlength:8,maxlength:256,required:''});
  const status=el('p',{class:'subtle',role:'status'}),save=el('button',{class:'primary',type:'submit'},'Сохранить пароль');
  const form=el('form',{method:'post',class:'form-grid password-form'},el('input',{type:'text',name:'username',autocomplete:'username',value:'admin',hidden:''}),field('Текущий пароль',current),field('Новый пароль (от 8 символов)',next),field('Повторите новый пароль',repeat),el('div',{class:'actions wide'},save));
  let pending=false;
  form.addEventListener('submit',async e=>{
    e.preventDefault();if(pending)return;
    if(next.value.length<8||next.value.length>256||next.value!==repeat.value){status.textContent='Пароли должны совпадать и содержать от 8 до 256 символов.';return;}
    pending=true;save.disabled=true;
    try{
      const r=await api('/api/password',{current:current.value,new:next.value});
      csrf=r.csrf;current.value=next.value=repeat.value='';
      status.textContent='Пароль изменён. Остальные сеансы завершены.';
    }catch(error){status.textContent=error.message}
    finally{pending=false;save.disabled=false;}
  });
  return panel('Смена пароля',el('div',{class:'workflow password-workflow'},form,status));
}
async function access(){
  const root=$('access');const d=el('div',{class:'workflow access-workflow'});root.replaceChildren(panel('Разрешённые сети',d),passwordPanel());
  try{
    const a=await api('/api/access');
    if(tab!=='access'||!d.isConnected)return;
    const nets=textArea('management-networks',a.networks.join('\n'),5);
    const command=textArea('management-command','',12);command.readOnly=true;
    const status=el('p',{class:'subtle',role:'status'});
    const copy=btn('Копировать команду',async()=>{try{await navigator.clipboard.writeText(command.value)}catch{command.focus();command.select()}},'secondary',true);
    const commandBox=el('div',{class:'access-command',hidden:''},field('Команда Terminal MikroTik',command),el('div',{class:'actions'},copy));
    nets.addEventListener('input',()=>{command.value='';copy.disabled=true;commandBox.hidden=true;status.textContent=''});
    const prepare=btn('Подготовить команду MikroTik',async()=>{prepare.disabled=true;command.value='';copy.disabled=true;commandBox.hidden=true;status.textContent='';try{
      const r=await api('/api/access/plan',{networks:cleanLines(nets.value)});
      command.value=r.command;copy.disabled=false;commandBox.hidden=false;status.textContent='Команда подготовлена; настройки ещё не изменены.';
    }catch(e){status.textContent=e.message}finally{prepare.disabled=false}},'primary');
    d.append(el('p',{class:'subtle'},'Текущий IP: '+a.client),
      field('Разрешённые приватные IPv4 CIDR (один на строку)',nets),
      el('p',{class:'subtle'},'Доступ по IP источника из разрешённых внутренних сетей. WAN запрещён.'),
      prepare,commandBox,
      el('p',{class:'subtle'},'Сначала штатно отключите перенаправление XGW и остановите контейнер. Выполните команду в Terminal, затем запустите контейнер. Проверьте доступ и Xray, только затем включите перенаправление.'),
      status);
  }catch(e){message(e.message,'error')}
}
function routerReport(){
  const d=el('dialog',{},el('div',{class:'dialog-head'},el('h2',{},'Состояние RouterOS')));
  let command=textArea('router-command',state.router_commands.status,9);command.readOnly=true;
  let report=textArea('router-report','',6);
  d.append(el('p',{},'Выполните команду в терминале MikroTik и вставьте вывод от XGW-STATUS до XGW-END.'),command,
    btn('Копировать команду',async()=>{try{await navigator.clipboard.writeText(command.value)}catch{command.focus();command.select()}}),
    field('Вывод RouterOS',report),el('div',{class:'actions right'},btn('Принять отчёт',async()=>{try{await api('/api/router/status',{report:report.value});d.close();await load()}catch(e){message(e.message,'error')}},'primary'),btn('Закрыть',()=>d.close())));
  d.addEventListener('close',()=>d.remove(),{once:true});document.body.append(d);d.showModal();
}
// The initial RouterOS anchors are installed manually, before policy application.
let wizardDialog=null;
function bootstrapWizard(){
  if(wizardDialog?.open)return;
  const d=el('dialog',{class:'bootstrap-wizard'}),body=el('div',{class:'bootstrap-body'});
  wizardDialog=d;d.append(body);
  const target=state.router_target||{lan_interface:'bridge',container_bridge:'bridge-xgw',container_name:'xgw'};
  const validIP=s=>/^\d{1,3}(\.\d{1,3}){3}$/.test(s)&&s.split('.').every(x=>Number(x)<=255&&String(Number(x))===x);
  let containerIP='172.31.255.2',working=false,closed=false,step=0,epoch=0;
  let policyReport=null;
  const labels={1:'Проверка RouterOS',2:'Установка базовых правил',3:'Подписки и узлы',4:'Выбор клиентов LAN',5:'Отключение перенаправления',6:'Применение правил RouterOS',7:'Сборка и запуск Xray',8:'Включение обслуживания',9:'Проверка и завершение'};
  const error=el('div',{});
  const refresh=async()=>{state=await api('/api/state');return state};
  const item=()=>state.router_candidate;
  const tx=()=>state.router_transaction;
  const enabled=()=>item()?.files?.includes('router-enable.rsc')===true;
  function showError(msg){error.replaceChildren(el('div',{class:'notice warn'},msg))}
  function layout(n,...content){
    step=n;epoch++;error.replaceChildren();
    body.replaceChildren(el('div',{class:'dialog-head'},el('h2',{},'Шаг '+n+' из 9 — '+labels[n])),
      el('div',{class:'wizard-progress','aria-label':'Прогресс '+n+' из 9'},...Array.from({length:9},(_,i)=>el('span',{class:i<n-1?'done':i===n-1?'current':''}))),
      ...content.filter(x=>x!=null),error,el('div',{class:'actions right'},btn('Продолжить позже',()=>d.close(),'secondary',working)));
  }
  async function run(fn){
    if(working||closed)return;
    working=true;
    const buttons=[...body.querySelectorAll('button')].map(b=>[b,b.disabled]);
    for(const [b] of buttons)b.disabled=true;
    error.replaceChildren();
    try{await fn()}catch(e){if(!closed)showError(e.message||String(e))}
    finally{working=false;for(const [b,was] of buttons)if(b.isConnected)b.disabled=was;const close=[...body.querySelectorAll('button')].find(b=>b.textContent==='Продолжить позже');if(close)close.disabled=false;}
  }
  function reportCommand(n,command,description,accept,{ip=false,extra=null,nextLabel='Проверить и продолжить'}={}){
    const t=textArea('wizard-command',command||'',9),r=textArea('wizard-report','',5);t.readOnly=true;t.wrap='off';
    const copy=btn('Копировать команду',async()=>{try{await navigator.clipboard.writeText(t.value);copy.textContent='Скопировано'}catch{t.focus();t.select();copy.textContent='Нажмите Ctrl+C'}},'secondary',!t.value);
    const next=btn(nextLabel,()=>run(()=>accept(r.value)),'primary',!t.value);
    const address=valueInput('wizard-ip',containerIP);
    function fill(){containerIP=address.value.trim();t.value=validIP(containerIP)?command.replaceAll('__XGW_IP__',containerIP):'';copy.disabled=next.disabled=!t.value;r.value='';}
    if(ip){address.addEventListener('input',fill);fill();}
    layout(n,el('p',{},description),ip?field('IPv4 контейнера (veth, не IP роутера)',address):null,
      field('Команда Terminal MikroTik',t),el('div',{class:'actions'},copy),field('Отчёт RouterOS',r),extra,el('div',{class:'actions right'},next));
    return {t,copy,next};
  }
  function inspectBootstrap(report,n){
    const lines=report.split(/\r?\n/).map(x=>x.trim());
    const flags=lines.filter(x=>/^XGW-BOOTSTRAP\|(BASE-MISSING|EMPTY|PARTIAL|READY|ACTIVE)$/.test(x));
    const marker='XGW-BOOTSTRAP-STEP|'+n;
    if(lines.filter(x=>x.startsWith('XGW-BOOTSTRAP-STEP|')).length!==1||!lines.includes(marker)||flags.length!==1||lines.filter(x=>x==='XGW-BOOTSTRAP-END').length!==1||lines.indexOf(marker)>lines.indexOf(flags[0])||lines.indexOf(flags[0])>lines.indexOf('XGW-BOOTSTRAP-END'))throw Error('Вставьте полный отчёт именно этого шага, включая XGW-BOOTSTRAP-END.');
    const err=lines.find(x=>x.startsWith('XGW-BOOTSTRAP-ERROR|'));
    if(err)throw Error('RouterOS: '+err.split('|').slice(1).join('|'));
    return flags[0].split('|')[1];
  }
  function bootstrap(n,verifyOnly=false){
    const first=n===1,command=first?state.router_commands.bootstrap_check:verifyOnly?state.router_commands.bootstrap_verify:state.router_commands.bootstrap;
    reportCommand(n,command,first?'Проверим существующий контур. Команда ничего не меняет.':verifyOnly?'Повторная проверка без изменения правил.':'Создаём базовые правила. Gate остаётся выключенным. Команда сама выведет отчёт.',async report=>{
      const kind=inspectBootstrap(report,n);
      if(kind==='READY'){await refresh();sourcesStep();return;}
      if(first&&kind==='EMPTY'){bootstrap(2);return;}
      if(kind==='ACTIVE')throw Error('Gate уже включён. Сначала отключите XGW штатной командой, затем повторите проверку.');
      if(kind==='PARTIAL')throw Error('Найдены неполные правила. Не повторяйте установку, пока не устранён конфликт.');
      if(kind==='BASE-MISSING')throw Error('Нет базового изолированного контура XGW. Проверьте сеть контейнера и правила доступа.');
      throw Error('Установка не завершена. Снимите отчёт без повторной установки.');
    },{ip:!first&&!verifyOnly,extra:first?el('div',{class:'actions'},btn('Команда отключения',()=>textDialog('Отключение XGW',state.router_commands.disable),'danger')):el('div',{class:'actions'},btn(verifyOnly?'Вернуться к установке':'Только повторная проверка',()=>bootstrap(2,!verifyOnly)))});
  }
  function sourcesStep(){
    const src=state.sources||[],count=src.reduce((sum,s)=>sum+(s.selected_count||0),0),missing=src.filter(s=>s.type==='HTTPS'&&!s.cached);
    const input=textArea('wizard-new-sources','',3);input.placeholder='https://… или vless://… / hy2://…';
    const ready=count>0;
    layout(3,el('p',{},'Подготовьте пул узлов. Загрузка подписок не меняет работающий Xray.'),
      ...src.map(s=>el('div',{class:'fact'},el('span',{},s.name),el('span',{},s.selected_count+' узлов · '+(s.error?'Ошибка источника'+(s.cached?', кэш сохранён':''):s.cached?'Кэш готов':'Нужна проверка')),btn('Фильтры и выбор',()=>sourceSelection(s,async()=>{await refresh();sourcesStep()}),'secondary mini',!s.nodes?.length))),
      !src.length?el('div',{class:'notice warn'},'Добавьте хотя бы один источник.'):null,
      field('Добавить источники (по одному на строку)',input),el('div',{class:'actions'},btn('Добавить',()=>run(async()=>{if(!input.value.trim())throw Error('Укажите ссылку');await api('/api/sources',{sources:input.value,mode:'append'});await refresh();sourcesStep()})),btn('Обновить подписки',()=>run(async()=>{await api('/api/sources/refresh',{});await waitJob(3);sourcesStep()}),'primary',!src.length),btn('Обновить отчёт',()=>run(async()=>{await refresh();sourcesStep()}))),
      el('div',{class:ready?'notice':'notice warn'},'Подходящих узлов: '+count+(missing.length?' · Без кэша: '+missing.map(s=>s.name).join(', '):'')),
      state.job.kind==='sources'?el('p',{class:'subtle'},state.job.message):null,
      el('div',{class:'actions right'},btn('Продолжить с этим пулом',()=>lanStep(),'primary',!ready)));
  }
  function lanStep(){
    const svc=draft.service,rows=el('div',{class:'wizard-lan-rows'});
    const mode=select('wizard-mode',Object.entries(modes),svc.mode);
    mode.addEventListener('change',()=>{svc.mode=mode.value;dirty=true;lanStep()});
    for(const c of svc.clients){
      const name=valueInput('',c.name),net=valueInput('',c.network),on=el('input',{type:'checkbox',checked:c.enabled}),prof=select('',[['','По IP / общий'],...(draft.profiles||[]).map(p=>[p.name,p.name])],c.profile||'');
      name.addEventListener('input',()=>{c.name=name.value;dirty=true});net.addEventListener('input',()=>{c.network=net.value;dirty=true});on.addEventListener('change',()=>{c.enabled=on.checked;dirty=true});prof.addEventListener('change',()=>{c.profile=prof.value||null;dirty=true});
      rows.append(el('div',{class:'wizard-lan-row'},on,name,net,prof,btn('×',()=>{svc.clients.splice(svc.clients.indexOf(c),1);dirty=true;lanStep()},'danger mini')));
    }
    const local=textArea('wizard-local',draft.local_bypass.join('\n'),3);
    local.addEventListener('input',()=>{draft.local_bypass=cleanLines(local.value);dirty=true});
    layout(4,field('Обслуживание LAN',mode),el('p',{class:'subtle'},'В режиме «Весь LAN» снятая галочка исключает устройство. Гостевой bridge не включается.'),
      rows,el('div',{class:'actions'},btn('Выбрать из LAN',()=>lanPicker(lanStep),'secondary',svc.mode==='off'),btn('+ IP / подсеть',()=>{svc.clients.push({name:'Устройство '+(svc.clients.length+1),network:'',enabled:svc.mode==='selected',profile:null});dirty=true;lanStep()})),
      field('Локальные IP-сети напрямую',local),
      el('div',{class:'actions right'},btn('Назад к подпискам',sourcesStep),btn('Сохранить и подготовить план',()=>run(async()=>{
        if(svc.mode==='selected'&&!svc.clients.some(c=>c.enabled))throw Error('Выберите хотя бы одно устройство или явно установите «Выключен».');
        if(svc.mode==='all'&&!confirm('Включить обслуживание всего основного LAN, кроме исключений?'))return;
        await api('/api/policy',{policy:draft});dirty=false;await refresh();
        draft=structuredClone(state.policy);
        const plan=await api('/api/router/plan',{});await api('/api/router/begin',{release:plan.release});await refresh();routerStep(5);
      }),'primary')));
  }
  function inspectReport(text,n,wantEnabled){
    const lines=text.split(/\r?\n/).map(x=>x.trim()),marker='XGW-WIZARD|'+item().release+'|'+n+'|OK';
    const err=lines.find(x=>x.startsWith('XGW-WIZARD-ERROR|'));
    if(err)throw Error('RouterOS: '+err.split('|').slice(1).join('|'));
    const flag='XGW-STATUS|'+(!wantEnabled);
    if(lines.filter(x=>x.startsWith('XGW-WIZARD|')).length!==1||!lines.includes(marker)||lines.filter(x=>x.startsWith('XGW-STATUS|')).length!==1||!lines.includes(flag)||lines.filter(x=>x==='XGW-END').length!==1||lines.filter(x=>x==='XGW-WIZARD-END').length!==1||!(lines.indexOf(flag)<lines.indexOf('XGW-END')&&lines.indexOf('XGW-END')<lines.indexOf(marker)&&lines.indexOf(marker)<lines.indexOf('XGW-WIZARD-END')))throw Error('Нужен полный отчёт текущего шага и поколения, с ожидаемым состоянием gate.');
  }
  const descriptions={
    5:'Временно отключаем перенаправление и сбрасываем только соединения XGW. Остальной firewall не изменяется.',
    6:'Применяем локальные сети и список клиентов. Gate остаётся выключенным.',
    8:'Xray готов. Включаем перенаправление выбранного LAN.',
    9:'После проверки сети выполните эту команду. Она прочитает фактическое состояние gate и отмеченные соединения.'
  };
  async function routerStep(n){
    const r=item();if(!r||!tx())throw Error('Нет текущего плана RouterOS.');
    const filename={5:'wizard-disable.rsc',6:'wizard-policy.rsc',8:'wizard-enable.rsc',9:'wizard-status.rsc'}[n];
    const test=el('input',{type:'checkbox',checked:false});
    const controls=reportCommand(n,'',n===8&&!enabled()?'Режим «Выключен»: проверяем, что gate остаётся выключенным.':descriptions[n],async report=>{
      inspectReport(report,n,n>=8&&enabled());
      if(n===5){await routerStep(6);return;}
      if(n===6){policyReport=report;await api('/api/router/prepared',{release:r.release,report});await refresh();xrayStep();return;}
      if(n===8){await routerStep(9);return;}
      if(!test.checked)throw Error(enabled()?'Проверьте интернет на выбранном устройстве и отметьте результат.':'Подтвердите, что обычный интернет работает при выключенном XGW.');
      await api('/api/router/confirm',{release:r.release,ack:true,report});await refresh();
      if(state.confirmed!==r.generation||!state.geo.core_ready||!state.has_active_policy)throw Error('Итоговое состояние не подтверждено.');
      finish();
    },{nextLabel:n===9?'Проверить и завершить':'Проверить и продолжить',extra:n>=8?el('div',{},n===9?el('label',{class:'check'},test,enabled()?'Проверил интернет и доступ к нужным ресурсам с выбранного LAN-устройства.':'Проверил обычный интернет; XGW намеренно выключен.'):null,el('div',{class:'actions spacer-top'},btn('Отключить XGW и вернуться к настройке',recover,'danger'))):null});
    const e=epoch;
    try{
      const response=await fetch('/api/download/'+r.release+'/'+filename,{credentials:'same-origin',cache:'no-store'});
      if(!response.ok)throw Error('Не удалось получить команду текущего шага');
      const code=await response.text();
      if(!closed&&epoch===e){controls.t.value=code;controls.copy.disabled=controls.next.disabled=false;}
    }catch(error){if(!closed&&epoch===e)showError(error.message)}
  }
  async function recover(){
    const r=item();if(!r||!tx())return;
    const controls=reportCommand(5,'','Отключаем XGW и отменяем незавершённое применение. После отчёта вернёмся к подпискам.',async report=>{
      inspectReport(report,5,false);await api('/api/router/abort',{release:r.release,ack:true,report});await refresh();draft=structuredClone(state.policy);dirty=false;policyReport=null;sourcesStep();
    });
    try{const response=await fetch('/api/download/'+r.release+'/wizard-abort.rsc',{credentials:'same-origin',cache:'no-store'});if(!response.ok)throw Error('Не удалось получить команду отключения');controls.t.value=await response.text();controls.copy.disabled=controls.next.disabled=false}catch(e){showError(e.message)}
  }
  async function waitJob(n){
    for(let i=0;i<500&&!closed&&step===n;i++){
      await refresh();
      if(state.job.state!=='building')return;
      showError(state.job.message||'Операция выполняется…');
      await new Promise(resolve=>setTimeout(resolve,2000));
    }
    if(!closed)throw Error('Операция ещё не закончилась. Обновите отчёт.');
  }
  function xrayStep(){
    const r=item(),phase=tx()?.phase,l=state.latest,j=state.job,busy=j.state==='building';
    if(phase==='ready'&&state.geo.core_ready){routerStep(8);return;}
    const candidate=phase==='prepared'&&l?.scope==='router'&&l.router_release===r.release&&state.draft_matches_latest;
    layout(7,el('div',{class:busy?'notice':j.state==='failed'?'notice warn':'notice'},j.message||'Проверка Xray'),
      candidate?el('div',{class:'facts'},fact('Узлы',l.nodes),fact('Проверено',date(l.validated_at))):null,
      candidate&&l.source_warnings?.length?el('div',{class:'notice warn'},'Подписки: '+l.source_warnings.map(w=>'№'+w.index+' — '+(w.state==='cached'?'сохранённый список':'нет кэша, не включена')).join('; ')):null,
      el('div',{class:'actions right'},btn('Обновить отчёт',()=>run(async()=>{await refresh();xrayStep()})),
        !busy&&candidate?btn('Применить проверенный Xray',()=>run(async()=>{await api('/api/apply',{release:l.release,router_ack:true});await refresh();xrayStep()}),'primary'):null,
        !busy?btn('Повторить сборку',()=>run(async()=>{await api('/api/router/prepared',{release:r.release,...(policyReport?{report:policyReport}:{})});await refresh();xrayStep()}),'secondary'):null),
      !busy?btn('Отключить XGW и вернуться к подпискам',recover,'danger'):null);
    if(busy){const e=epoch;setTimeout(async()=>{if(!closed&&epoch===e&&!working){try{await refresh();xrayStep()}catch(err){showError(err.message)}}else if(!closed&&epoch===e){setTimeout(()=>{if(!closed&&epoch===e)xrayStep()},1000)}},2000);}
  }
  function finish(){
    step=10;epoch++;
    const active=state.router_status?.gate_enabled===true;
    body.replaceChildren(el('div',{class:'dialog-head'},el('h2',{},'Настройка завершена')),
      el('div',{class:'notice'},active?'Xray работает, RouterOS подтверждён, обслуживание LAN включено.':'Xray работает, RouterOS подтверждён. Обслуживание LAN намеренно выключено.'),
      el('div',{class:'facts'},fact('Xray','Готов'),fact('Активные узлы',(state.active.nodes||[]).length),fact('RouterOS',state.confirmed),fact('Режим LAN',modes[state.confirmed_service?.mode]),fact('Gate',active?'Включён':'Отключён'),fact('Клиенты по отчёту',state.router_status?.clients?.join(', ')||'Нет отмеченных соединений')),
      state.router_status?.truncated||state.router_status?.skipped_clients?el('div',{class:'notice warn'},'Снимок клиентов неполный: '+(state.router_status.skipped_clients||0)+' записей пропущено.' ):el('div',{}),
      el('div',{class:'notice'},el('h3',{},'Следующие шаги'),
        el('p',{},'В разделе «Маршрутизация» настройте правила, выход по умолчанию и при необходимости профили устройств. Примените правила Xray.'),
        el('p',{},'В разделе «Серверы и подписки» проверьте список узлов. При необходимости исключите лишние и нерабочие узлы через «Фильтры и выбор», затем примените пул узлов.'),
        el('p',{},'После применения изменений повторно проверьте доступ к нужным ресурсам.')),
      el('div',{class:'actions right'},
        btn('Готово',()=>{d.close();tab='overview';render()}),
        btn('Проверить подписки',()=>{d.close();tab='servers';render()}),
        btn('Настроить маршрутизацию',()=>{d.close();tab='routing';render()},'primary')));
  }
  function resume(){
    if(tx()){
      if(tx().phase==='ready'){routerStep(8);return;}
      if(tx().phase==='prepared'){xrayStep();return;}
      routerStep(5);return;
    }
    bootstrap(1);
  }
  d.addEventListener('cancel',e=>{if(working)e.preventDefault()});
  d.addEventListener('close',()=>{closed=true;wizardDialog=null;d.remove();load().catch(()=>{})},{once:true});
  document.body.append(d);d.showModal();resume();
}
function maybeStartWizard(){
  if(state?.mode==='tproxy'&&!state.confirmed&&!wizardDialog?.open)bootstrapWizard();
}
// The device picker is based on a snapshot, not inferred online status.
function coversIp(network,ip){
  const toNum=v=>{const p=v.split('.');return p.length===4&&p.every(x=>/^\d+$/.test(x)&&Number(x)<=255)?p.reduce((a,x)=>a*256+Number(x),0):NaN};
  const [addr,len='32']=network.trim().split('/'),a=toNum(addr),b=toNum(ip),prefix=Number(len);
  if(!Number.isFinite(a)||!Number.isFinite(b)||!Number.isInteger(prefix)||prefix<0||prefix>32)return false;
  const block=2**(32-prefix);return Math.floor(a/block)===Math.floor(b/block);
}
function lanPicker(onDone){
  const svc=draft.service,all=svc.mode==='all';
  const d=el('dialog',{class:'device-picker'},el('div',{class:'dialog-head'},el('h2',{},all?'Исключения из LAN':'Выбор устройств LAN')));
  let snapshot=state.router_devices,selected=new Set();
  const search=valueInput('device-search','',{type:'search',placeholder:'Имя, комментарий, IP или MAC'});
  const info=el('p',{class:'subtle'}),rows=el('div',{class:'table-wrap picker-table'}),error=el('p',{class:'error'});
  const command=textArea('device-command',state.router_commands.devices,8);command.readOnly=true;
  const report=textArea('device-report','',5);
  const known=n=>svc.clients.some(c=>coversIp(c.network,n.ip));
  const visible=()=> (snapshot?.devices||[]).filter(n=>matchName([n.name,n.ip,n.mac,n.comment||''].join(' ')).includes(matchName(search.value.trim())));
  const apply=btn(all?'Исключить выбранные':'Добавить выбранные',()=>{
    const chosen=(snapshot?.devices||[]).filter(n=>selected.has(n.ip)&&!known(n));
    if(svc.clients.length+chosen.length>256){error.textContent='Не более 256 записей в плане LAN';return}
    for(const n of chosen)svc.clients.push({name:(n.comment||n.name).slice(0,80),network:n.ip+'/32',enabled:!all,profile:null});
    d.close();change();if(typeof onDone==='function')onDone();
  },'primary',true);
  function draw(){
    const items=visible(),body=el('tbody');
    for(const n of items){
      const already=known(n),box=el('input',{type:'checkbox',checked:selected.has(n.ip),disabled:already,'aria-label':'Выбрать '+n.name});
      box.addEventListener('change',()=>{if(box.checked)selected.add(n.ip);else selected.delete(n.ip);updateInfo()});
      body.append(el('tr',{class:already?'in-plan':''},el('td',{},box),el('td',{},el('strong',{},n.name),n.comment?el('div',{class:'comment'},n.comment):null,already?el('div',{class:'comment'},'Уже в плане'):null),el('td',{class:'mono'},n.ip),el('td',{class:'mono'},n.mac),el('td',{},pill(n.source,n.source==='DHCP'?'good':'')),el('td',{},pill(n.assignment==='static'?'Статическая':n.assignment==='dynamic'?'Динамическая':'Неизвестно',n.assignment==='static'?'good':n.assignment==='dynamic'?'warn':''))));
    }
    rows.replaceChildren(el('table',{},el('thead',{},el('tr',{},...['','Устройство / комментарий','IPv4','MAC','Источник','Аренда IP'].map(t=>el('th',{},t)))),body));
    if(!items.length)rows.append(el('div',{class:'empty'},snapshot?'Нет подходящих устройств':'Сначала получите список из RouterOS'));
    updateInfo();
  }
  function updateInfo(){
    info.textContent=(snapshot?'Снимок: '+date(snapshot.received_at)+' · '+snapshot.devices.length+' устройств':'Снимок ещё не получен')+' · Выбрано: '+selected.size+(snapshot?.truncated?' · Список ограничен 512 записями':'');
    apply.disabled=!selected.size;
  }
  function bulk(enable){for(const n of visible())if(!known(n)){if(enable)selected.add(n.ip);else selected.delete(n.ip)}draw()}
  const fetchPanel=el('details',{class:'device-import'},el('summary',{},'Получить / обновить список из RouterOS'),el('p',{class:'subtle'},'Команда читает DHCP-аренды и ARP на '+(state.router_target?.lan_interface||'bridge')+'. Ничего не меняет. Вставьте полный вывод, включая XGW-DEVICES-BEGIN и XGW-DEVICES-END.'),command,
    btn('Копировать команду',async()=>{try{await navigator.clipboard.writeText(command.value)}catch{command.focus();command.select()}}),
    field('Вывод RouterOS',report),btn('Загрузить список',async()=>{try{snapshot=await api('/api/router/devices',{report:report.value});state.router_devices=snapshot;selected.clear();report.value='';error.textContent='';fetchPanel.open=false;draw()}catch(e){error.textContent=e.message}},'primary'));
  fetchPanel.open=!snapshot||snapshot.devices.some(n=>!n.assignment);
  d.append(el('p',{class:'subtle'},all?'Выберите устройства, которым не нужен XGW. Остальной LAN останется в плане.':'Отметьте устройства, которые хотите обслуживать через XGW. Ранее добавленные записи можно менять в основном списке.'),fetchPanel,search,el('p',{class:'subtle'},'ARP не показывает способ назначения IP. Для стабильного IP закрепите DHCP-аренду.'),
    el('div',{class:'actions spacer-top'},btn('Выбрать найденные',()=>bulk(true)),btn('Снять выбор',()=>bulk(false))),info,rows,error,el('div',{class:'actions right spacer-top'},apply,btn('Отмена',()=>d.close())));
  search.addEventListener('input',draw);draw();
  d.addEventListener('close',()=>d.remove(),{once:true});document.body.append(d);d.showModal();
}
function servicePanel(){
  const svc=draft.service,obs=state.router_status;
  const modeButtons=el('div',{class:'profile-tabs'},Object.entries(modes).map(([v,name])=>btn(name,()=>{svc.mode=v;change()},svc.mode===v?'primary':'secondary')));
  const body=el('tbody');
  for(const [i,c] of svc.clients.entries()){
    let name=valueInput('client-name-'+i,c.name,{maxlength:80}),net=valueInput('client-net-'+i,c.network),prof=select('client-profile-'+i,[['','По IP / общий'],...(draft.profiles||[]).map(p=>[p.name,p.name])],c.profile||''),en=el('input',{type:'checkbox',checked:c.enabled,'aria-label':'Обслуживать '+c.name});
    name.addEventListener('input',()=>{c.name=name.value;dirty=true});
    net.addEventListener('input',()=>{c.network=net.value;dirty=true});
    prof.addEventListener('change',()=>{c.profile=prof.value||null;dirty=true});
    en.addEventListener('change',()=>{c.enabled=en.checked;change()});
    const desired=svc.mode!=='off'&&c.enabled;
    body.append(el('tr',{},el('td',{},en),el('td',{},name),el('td',{},net),el('td',{},prof),el('td',{},pill(desired?'Включён в черновике':'Исключён',desired?'good':'')),el('td',{},btn('×',()=>{svc.clients.splice(i,1);change()},'danger mini'))));
  }
  let table=el('div',{class:'table-wrap'},el('table',{},el('thead',{},el('tr',{},...['Вкл.','Устройство','IP / CIDR','Профиль','План',''].map(x=>el('th',{},x)))),body));
  let seen=obs?el('div',{},fact('Gate по отчёту',obs.gate_enabled?'Включён':'Отключён'),fact('Получен',date(obs.received_at)),fact('Источники с отмеченными соединениями',obs.clients.join(', ')||'Нет'),obs.truncated?el('p',{class:'subtle'},'Снимок ограничен; показаны не все источники.'):null,obs.skipped_clients?el('p',{class:'subtle'},'Пропущено недоступных или некорректных записей: '+obs.skipped_clients):null):el('p',{class:'muted'},'Фактическое состояние неизвестно — нужен отчёт RouterOS.');
  return panel('Обслуживание LAN',el('div',{},modeButtons,el('p',{class:'subtle'},'Контур: '+(state.router_target?.lan_interface||'bridge')+', только IPv4 TCP/UDP. В режиме «Весь LAN» снятая галочка исключает устройство; гостевая сеть не включается.'),table,
    el('div',{class:'actions'},btn('Выбрать из LAN',lanPicker,'primary',svc.mode==='off'),btn('+ IP / подсеть',()=>{svc.clients.push({name:'Устройство '+(svc.clients.length+1),network:'',enabled:true,profile:null});change()}),
      btn('Сохранить черновик',saveDraft),btn('Подготовить RouterOS',prepareRouter,'primary',state.job.state==='building'||!!state.router_transaction)),
    el('div',{class:'spacer'}),el('div',{class:'facts'},fact('Последний подтверждённый режим',modes[state.confirmed_service?.mode]||'Не подтверждён'),seen),
    el('div',{class:'actions'},btn('Проверить RouterOS',routerReport),btn('Отключить XGW (команда)',()=>textDialog('Отключение на RouterOS',state.router_commands.disable),'danger'),
     btn('Настройка RouterOS',()=>switchTab('releases')),state.mode==='tproxy'&&!state.confirmed?btn(state.router_transaction?'Продолжить мастер':'Мастер первичной настройки',bootstrapWizard):null),
    el('p',{class:'subtle'},'Кнопки выбора режима меняют черновик. Команды выполняются вручную; отчёт — снимок, не онлайн-мониторинг.')));
}
function lan(){ $('lan').replaceChildren(servicePanel()); }
function lanSummary(){const obs=state.router_status;return panel('LAN',el('div',{class:'facts'},fact('Подтверждённый режим',modes[state.confirmed_service?.mode]||'Не подтверждён'),fact('Gate по отчёту',obs?(obs.gate_enabled?'Включён':'Отключён'):'Неизвестно'),fact('Снимок RouterOS',date(obs?.received_at))),btn('Настроить LAN',()=>switchTab('lan')))}
function overview(){let g=state.geo,latest=state.latest;let root=$('overview');const opened=$('overview-diagnostics')?.open||false;root.replaceChildren(reactivation(),el('div',{class:'grid'},metric('Xray',g.core_ready?'Готов':'Не готов','Готовность локального SOCKS, не всех узлов'),metric('Узлы прокси',state.active.file_matches_core?state.active.nodes.length:'—','В активной конфигурации'),metric('Geo-базы',mib((g.files?.geoip?.size||0)+(g.files?.geosite?.size||0)),g.active==='builtin'?'Встроенные':'На постоянном хранилище')),el('div',{id:'traffic-view'}),lanSummary(),el('details',{id:'overview-diagnostics',class:'panel'},el('summary',{},'Диагностика'),el('div',{class:'grid two'},panel('Состояние шлюза',el('div',{class:'facts'},fact('Состояние',g.state),fact('Активные Geo',g.active),fact('Предыдущие Geo',g.previous),fact('Последнее обновление',date(g.last_success)),fact('Результат',g.last_result),fact('Свободное место',mib(state.disk_free)))),panel('Конфигурация',el('div',{class:'facts'},fact('Активный SHA256',state.active.sha256),fact('Файл совпадает с процессом',state.active.file_matches_core?'Да':'Нет / неизвестно'),fact('Правил Xray',state.active.rules),fact('Кандидат',latest?latest.release:'Не создан'),fact('Подтверждённый RouterOS',state.confirmed||'Не подтверждён')))),panel('Последняя операция',el('div',{},el('p',{},state.job.message||'Нет активной сборки'),g.last_error?el('p',{class:'error'},g.last_error):null),btn('Конфигурации',()=>switchTab('releases')))));$('overview-diagnostics').open=opened;renderTraffic();refreshTraffic()}
let updateResult=null,updateBusy=false;
function reactivation(){
  if(!state.upgrade_pending&&!(state.confirmed_service?.mode!=='off'&&state.confirmed&&state.router_status?.gate_enabled===false))return el('div',{hidden:''});
  return el('div',{class:'notice warn'},el('strong',{},'Перенаправление LAN: требуется проверка'),el('p',{},'После обновления старый отчёт недействителен. Проверьте Xray и RouterOS. Если режим обслуживания не выключен, выполните команду активации после проверки.'),
    el('div',{class:'actions'},btn('Проверить RouterOS',routerReport),state.resume_command?btn('Команда включения LAN',()=>textDialog('Включение LAN после проверки',state.resume_command),'primary'):btn('Конфигурации Xray',()=>switchTab('releases'))));
}
function updates(){
  const root=$('updates'),r=updateResult;
  root.replaceChildren(reactivation(),panel('Версия XGW',el('div',{class:'workflow'},
    fact('Установлено',(state.version||'0.9.4')+' Beta'),
    fact('Доступный выпуск',r?.available?(r.available+(r.beta?' Beta':'')):'—'),
    r?.error?el('p',{class:'error'},r.error):null,
    r?.checked&&!r.newer?el('p',{class:'muted'},'Более нового готового выпуска не найдено.'):null,
    !r?el('p',{class:'muted'},'Проверьте GitHub, чтобы найти новый выпуск. Обновления не выполняются автоматически.'):null,
    updateBusy?el('p',{class:'muted'},'Проверка GitHub…'):null,
    r?.newer?el('div',{class:'notice warn'},'Установщик сохранит копию /config и /state после остановки старого контейнера. Проверьте свободное место и сохраните важные данные отдельно. После обновления LAN останется выключенным.'):null,
    r?.newer&&!r.immutable?el('p',{class:'subtle'},'Выпуск не отмечен GitHub как неизменяемый. SHA-512 проверяет целостность, но не независимую подпись автора.'):null,
    r?.newer?el('div',{class:'actions'},btn('Команда обновления MikroTik',()=>textDialog('Загрузка и запуск update.rsc',r.command),'primary',!r.command||state.job.state==='building'||!!state.router_transaction),el('a',{class:'button secondary',href:r.release_url,target:'_blank',rel:'noopener noreferrer'},'Выпуск на GitHub')):null)),
    panel('Откат версии',el('div',{class:'workflow'},el('p',{},'Предыдущий контейнер сохраняется. Откат не восстанавливает автоматически общие данные /state и /config. При необходимости восстановите резервную копию до запуска старой версии.'),
    btn('Команда отката MikroTik',()=>textDialog('Откат контейнера', state.rollback_command),'secondary',!state.rollback_command),
    el('p',{class:'subtle'},'Без сети импортируйте rollback.rsc из установочного ZIP. Gate после отката остаётся выключенным.'))),
    panel('Очистка старых версий',el('div',{class:'workflow'},
    el('p',{},'После проверки Xray и LAN оставьте только предыдущий контейнер для отката. Резервные копии config/state и неизвестные каталоги не удаляются.'),
    btn('Команда очистки MikroTik',()=>{if(confirm('Новая версия проверена? Команда удалит старые остановленные контейнеры XGW, кроме непосредственного предыдущего.'))textDialog('Очистка старых контейнеров',state.cleanup_command)},'secondary',!state.cleanup_command||!state.geo?.core_ready||!!state.upgrade_pending||!!state.router_transaction),
    el('p',{class:'subtle'},'Без сети импортируйте cleanup.rsc из установочного ZIP только после проверки новой версии.'))));
}
async function checkUpdates(){
  if(updateBusy)return;updateBusy=true;updates();
  try{updateResult=await api('/api/updates')}catch(e){updateResult={error:e.message}}
  finally{updateBusy=false;if(tab==='updates')updates()}
}
let trafficPeriod='hour',trafficData=null,trafficBusy=false,trafficError='';
const trafficPeriods={hour:'Час',day:'Сутки',week:'Неделя',month:'Месяц'};
function bytes(n){if(!Number.isFinite(n))return '—';const units=['Б','КиБ','МиБ','ГиБ','ТиБ'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toLocaleString('ru-RU',{maximumFractionDigits:i?1:0})+' '+units[i]}
function speed(n){return Number.isFinite(n)?(n/1e6).toLocaleString('ru-RU',{maximumFractionDigits:2})+' Мбит/с':'—'}
async function refreshTraffic(){
  if(trafficBusy||!csrf||tab!=='overview')return;
  trafficBusy=true;const period=trafficPeriod;
  try{const r=await api('/api/traffic?period='+period);if(period===trafficPeriod){trafficData=r;trafficError=''}}
  catch(e){trafficError=e.message}
  finally{trafficBusy=false;if(tab==='overview'){renderTraffic();if(period!==trafficPeriod)refreshTraffic()}}
}
function trafficGraph(data,step,period){
  const n={hour:60,day:288,week:168,month:240}[period],end=Math.floor(Date.now()/1000/step)*step;
  const points=new Map(data.points.map(p=>[p[0],p.slice(1)]));
  const max=Math.max(1,...data.points.flatMap(p=>p.slice(1)));
  const canvas=el('canvas',{class:'traffic-chart',width:900,height:156,role:'img','aria-label':'Трафик по интервалам, входящий и исходящий'});
  const c=canvas.getContext('2d');if(!c)return canvas;
  c.fillStyle='#e2e8eb';for(let i=0;i<4;i++){let y=i*42+6;c.fillRect(0,y,900,1)}
  const w=900/n;
  for(let i=0;i<n;i++){const p=points.get(end-(n-1-i)*step);if(!p)continue;
    for(let d=0;d<2;d++){const h=p[d]/max*132;if(!h)continue;c.fillStyle=d?'#aa4b13':'#2856bb';c.fillRect(i*w+d*w/2,140-h,Math.max(1,w/2-.5),h)}}
  return el('div',{},el('div',{class:'chart-scale'},bytes(max)+' / интервал'),canvas,el('div',{class:'chart-scale'},'−'+trafficPeriods[period],el('span',{},'Сейчас')),el('p',{class:'subtle'},'↓ медный · ↑ синий · пустые интервалы — нет записанного трафика или измерений.'));
}
function trafficTable(data,kind,labels){
  const devices=new Map((state.router_devices?.devices||[]).map(d=>[d.ip,d]));
  const nodes=new Map((state.active.nodes||[]).map(n=>[n.tag,n]));
  const rows=data.rows.map(r=>{
    const current=labels[r.key],node=current&&nodes.get(current.tag);
    const title=kind==='client'?(r.key==='other'?'Остальные':(devices.get(r.key)?.name||r.key)):
      r.key==='direct'?'WAN напрямую':r.key==='block'?'Блокировка (байты)':r.key==='other'?'Остальные':node?.name||current?.name||'Прежний узел '+r.key.slice(-8);
    const desc=kind==='client'&&title!==r.key?r.key:kind==='outbound'&&node?node.address:'';
    const quality=node?.observation?.status;
    const delay=node?.observation?.delay_ms;
    return el('tr',{},el('td',{},el('strong',{},title),desc?el('div',{class:'subtle'},desc):null),
      el('td',{},speed(r.rate?.[1])),el('td',{},speed(r.rate?.[0])),el('td',{},bytes(r.total[1])),el('td',{},bytes(r.total[0])),
      kind==='outbound'?el('td',{},quality==='up'?'Доступен'+(Number.isFinite(delay)?' · '+delay+' мс':''):quality==='down'?'Недоступен':Number.isFinite(delay)?delay+' мс':'—'):null);
  });
  return el('div',{class:'table-wrap'},el('table',{},el('thead',{},el('tr',{},...['Устройство / выход','↓ Сейчас','↑ Сейчас','↓ За период','↑ За период',...(kind==='outbound'?['Задержка']:[])].map(x=>el('th',{},x)))),el('tbody',{},rows.length?rows:el('tr',{},el('td',{colspan:kind==='outbound'?6:5},'Пока нет записей')))),data.truncated?el('p',{class:'subtle'},'Список ограничен. Показано до 128 наиболее активных записей; учёт клиентов — до 1024 IP за запуск.'):null);
}
function renderTraffic(){
  const root=$('traffic-view');if(!root)return;
  const r=trafficData&&trafficData.period===trafficPeriod?trafficData:null;
  const buttons=el('div',{class:'actions'},...Object.entries(trafficPeriods).map(([k,t])=>btn(t,()=>{trafficPeriod=k;renderTraffic();refreshTraffic()},k===trafficPeriod?'primary':'secondary')));
  if(!r){root.replaceChildren(panel('Трафик XGW',el('p',{class:'muted'},trafficError||'Получение статистики…'),buttons));return}
  const a=r.client,b=r.outbound;
  const stale=!r.sample_at||Date.now()/1000-r.sample_at>30;
  const valid=!stale&&a.status==='available';
  const collected=(d)=>d.status==='available'&&!stale?'Сбор каждые 5 секунд':d.status==='warming'&&!stale?'Накопление первой выборки':'Нет текущих измерений';
  const historyNote=r.history_ok?'С момента начала сбора; последние измерения сохраняются раз в минуту.':'История недоступна или неполна.';
  const group=(key)=>b.groups?.[key]??0;
  root.replaceChildren(panel('Трафик LAN через XGW',el('div',{class:'workflow'},el('div',{class:'grid'},metric('↓ Приём',valid?speed(a.rate?.[1]):'—',collected(a)),metric('↑ Передача',valid?speed(a.rate?.[0]):'—',collected(a)),metric('За период',r.history_ok&&a.points.length?bytes(a.total[0]+a.total[1]):'—',historyNote)),
    trafficGraph(a,r.step,trafficPeriod),trafficTable(a,'client',r.labels),el('p',{class:'subtle'},'IPv4 TCP/UDP, попавшие в контейнер. Имена — из последнего снимка LAN. Не включает обход XGW на RouterOS; счётчики пакетов могут отличаться от полезной нагрузки.')),buttons),
    panel('Выходы Xray',el('div',{class:'workflow'},el('div',{class:'grid'},metric('Через прокси',r.history_ok&&b.points.length?bytes(group('proxy')):'—',collected(b)),metric('Прямой выход',r.history_ok&&b.points.length?bytes(group('direct')):'—','Через Xray, без прокси'),metric('Блокировка',r.history_ok&&b.points.length?bytes(group('block')):'—','Учтённые Xray байты, не число блокировок')),
    trafficGraph(b,r.step,trafficPeriod),trafficTable(b,'outbound',r.labels),el('p',{class:'subtle'},'Счётчики полезной нагрузки Xray, включая служебные проверки. Не суммируйте их с трафиком LAN.'),b.status==='unavailable'?el('div',{class:'notice warn action-notice'},el('div',{},el('strong',{},'Нет счётчиков Xray'),el('p',{},'Примените актуальную конфигурацию Xray и проверьте готовность.')),btn('Применить Xray',()=>build('xray'),'primary',state.job.state==='building'||!!state.router_transaction)):null)));
}

async function revealSource(s,edit=false){
  try{
    const r=await api('/api/sources/reveal',{index:s.index,id:s.id});
    if(!edit){textDialog(s.name,r.url);return}
    const d=el('dialog',{},el('div',{class:'dialog-head'},el('h2',{},'Изменить источник')));
    const name=valueInput('source-edit-name',s.name,{maxlength:120});
    const url=textArea('source-edit-url',r.url,4);
    d.append(field('Название',name),field('Ссылка',url),el('div',{class:'actions right'},btn('Сохранить',async()=>{try{await api('/api/sources',{mode:'edit',index:s.index,id:s.id,name:name.value.trim(),sources:url.value});d.close();await load();message('Источник сохранён. Обновите подписку перед сборкой.')}catch(e){message(e.message,'error')}},'primary'),btn('Отмена',()=>d.close())));
    d.addEventListener('close',()=>d.remove(),{once:true});document.body.append(d);d.showModal();
  }catch(e){message(e.message,'error')}
}
const matchName=s=>s.normalize('NFC').toLowerCase().replace(/[\uFE0E\uFE0F]/g,'');
function sourceSelection(s,onDone){
  const d=el('dialog',{class:'source-selection'},el('div',{class:'dialog-head'},el('h2',{},'Фильтры и выбор · '+s.name)));
  const excludes=textArea('source-excludes',(s.exclude_names||[]).join('\n'),3);
  excludes.placeholder='Введите текст исключения…';
  const search=valueInput('source-search','',{placeholder:'Поиск по названию узла',type:'search'});
  const disabled=new Set(s.nodes.filter(n=>n.id&&!n.manual_enabled).map(n=>n.id));
  const result=el('div',{class:'table-wrap source-choice-table'});
  const count=el('p',{class:'subtle'});
  const error=el('p',{class:'error'});
  const matching=()=>s.nodes.filter(n=>matchName(n.name).includes(matchName(search.value.trim())));
  const exclusion=n=>cleanLines(excludes.value).find(t=>matchName(t)&&matchName(n.name).includes(matchName(t)));
  function draw(){
    const visible=matching();
    const available=s.nodes.filter(n=>n.compatible&&!disabled.has(n.id)&&!exclusion(n)).length;
    count.textContent='Найдено: '+visible.length+' из '+s.nodes.length+' · Фильтр исключает: '+s.nodes.filter(n=>!!exclusion(n)).length+' · В кандидат: '+available;
    const body=el('tbody',{},visible.map(n=>{
      const checked=!disabled.has(n.id);
      const box=el('input',{type:'checkbox',checked,disabled:!n.id||!n.compatible,'aria-label':'Использовать '+n.name});
      box.addEventListener('change',()=>{if(box.checked)disabled.delete(n.id);else disabled.add(n.id);draw()});
      const reason=!n.compatible?n.reason:exclusion(n)?'Фильтр: '+exclusion(n):checked?'Будет использован':'Отключён вручную';
      return el('tr',{class:exclusion(n)?'filtered-row':''},el('td',{},box),el('td',{},n.name),el('td',{},n.protocol.toUpperCase()),el('td',{},pill(reason,n.compatible&&checked&&!exclusion(n)?'good':'')));
    }));
    result.replaceChildren(el('table',{},el('thead',{},el('tr',{},...['Вкл.','Название','Протокол','Результат'].map(t=>el('th',{},t)))),body));
    if(!visible.length)result.append(el('div',{class:'empty'},'Нет подходящих записей'));
  }
  function bulk(enable){
    for(const n of matching())if(n.compatible&&n.id){if(enable)disabled.delete(n.id);else disabled.add(n.id)}
    draw();
  }
  search.addEventListener('input',draw);excludes.addEventListener('input',draw);
  const save=btn('Сохранить фильтры',async()=>{
    save.disabled=true;
    try{
      await api('/api/sources/selection',{index:s.index,id:s.id,content_sha256:s.content_sha256,exclude_names:cleanLines(excludes.value),manual_disabled:[...disabled]});
      d.close();await load();message('Фильтры и ручной выбор сохранены. Для применения соберите конфигурацию.');if(typeof onDone==='function')await onDone();
    }catch(e){error.textContent=e.message;save.disabled=false}
  },'primary');
  d.append(field('Исключать по названию (одна строка — одно условие)',excludes),
    el('p',{class:'subtle'},'Например, введите Автовыбор и 🏳️ отдельными строками. Любое совпадение исключает узел. Фильтр действует при сборке и обновлении; снятые вручную галочки сохраняются отдельно.'),
    field('Поиск в списке',search),el('div',{class:'actions spacer-top'},
      btn('Отметить найденные',()=>bulk(true),'secondary',!s.selection_ready),
      btn('Снять галочки с найденных',()=>bulk(false),'secondary',!s.selection_ready)),
    count,result,(s.catalog_stale||!s.selection_ready)?el('div',{class:'notice warn'},'Каталог предыдущей версии. Обновите подписку для получения сохранённых узлов.'):null,
    el('p',{class:'subtle'},'Новые узлы по умолчанию включены, если они не исключены фильтром.'),error,
    el('div',{class:'actions right'},save,btn('Отмена',()=>d.close())));
  draw();d.addEventListener('close',()=>d.remove(),{once:true});document.body.append(d);d.showModal();
}
const strategyNames={leastLoad:'Стабильные узлы (задержка и потери)',leastPing:'Минимальная задержка',roundRobin:'По очереди'};
const nodeStatus={up:['Доступен','good'],down:['Нет ответа','block'],pending:['Ожидание','warn'],unknown:['Нет данных','']};
let outboundQuery='',outboundSort='selected',outboundBusy=false,serverEditing=false,catalogPollBusy=false;
function drawOutbounds(){
  const root=$('outbound-results');if(!root)return;
  const a=state.active,items=a.nodes||[];
  const balance=a.balancer_selection,active=balance?.override?[balance.override]:(balance?.tags||[]);
  const chosen=n=>active.includes(n.tag);
  const choice=n=>!balance?pill('Нет данных'):chosen(n)?pill(balance.override?'Принудительно':a.strategy==='roundRobin'?'Кандидат':'Выбран','good'):pill('Не выбран');
  const known=n=>nodeStatus[n.observation?.status]||nodeStatus.unknown;
  const delay=n=>n.observation?.status==='up'&&Number.isFinite(n.observation.delay_ms)?n.observation.delay_ms:Infinity;
  const order={up:0,pending:1,down:2,unknown:3};
  let visible=items.filter(n=>matchName([n.name,n.tag,n.source,n.address,n.protocol,n.transport].filter(Boolean).join(' ')).includes(matchName(outboundQuery)));
  visible.sort((a,b)=>{if(outboundSort==='selected')return Number(chosen(b))-Number(chosen(a))||(delay(a)-delay(b))||0;if(outboundSort==='latency')return (delay(a)-delay(b))||((order[a.observation?.status]??3)-(order[b.observation?.status]??3));if(outboundSort==='status')return (order[a.observation?.status]??3)-(order[b.observation?.status]??3);return String(outboundSort==='source'?a.source||'':a.name||a.tag).localeCompare(String(outboundSort==='source'?b.source||'':b.name||b.tag),'ru')});
  const summary=el('div',{class:'outbound-summary'},pill(items.length+' узлов'),balance?pill(items.filter(chosen).length+(a.strategy==='roundRobin'&&!balance.override?' кандидатов':' выбрано'),'good'):null,pill(items.filter(n=>n.observation?.status==='up').length+' доступны','good'),pill(items.filter(n=>n.observation?.status==='down').length+' без ответа','block'),pill(items.filter(n=>!['up','down'].includes(n.observation?.status)).length+' без результата','warn'));
  let rows=el('tbody');
  for(const n of visible){
    let st=known(n),o=n.observation||{},source=state.sources.filter(s=>s.name===n.source);
    let latency=Number.isFinite(delay(n))?el('span',{class:'latency '+(delay(n)<150?'fast':delay(n)<500?'medium':'slow')},Math.round(delay(n))+' мс'):'—';
    rows.append(el('tr',{},el('td',{},el('strong',{},n.name||(n.address?(n.address+(n.port?':'+n.port:'')):'Без имени')),!n.name?el('div',{class:'comment'},'Имя не сохранено в старом конфиге'):null),el('td',{},n.source||'—'),el('td',{},pill(n.protocol==='hysteria'?'Hysteria2':n.protocol.toUpperCase(),'proxy'),el('div',{class:'comment'},[n.transport,n.security].filter(Boolean).join(' · '))),el('td',{class:'address-cell'},n.address? n.address+(n.port?':'+n.port:''):'—'),el('td',{},pill(st[0],st[1]),o.samples?el('div',{class:'comment'},'Неудач: '+(o.failures??0)+' / '+o.samples):null),el('td',{class:'latency-cell'},latency),el('td',{},choice(n)),el('td',{},source.length===1?btn('Выбор',()=>sourceSelection(source[0]),'secondary mini',state.job.state==='building'):null)));
  }
  root.replaceChildren(state.job.state==='building'?el('div',{class:'notice'},state.job.message||'Идёт обновление конфигурации.'):!state.active_sources_match?el('div',{class:'notice warn'},state.job.state==='failed'?(state.job.message||'Новые настройки не применены. Показан предыдущий рабочий пул.'):'Показан фактически работающий пул. Сохранённые настройки ещё не применены.',el('div',{class:'actions spacer-top'},btn('Применить пул узлов',()=>build('nodes'),'primary',!!state.router_transaction))):null,summary,el('p',{class:'subtle'},balance?('Выбор Xray · '+date(a.balancer_read_at)+(balance.override?' · Принудительный выход: '+(names[balance.override]||balance.override):!active.length&&a.fallback&&a.strategy!=='roundRobin'?' · Нет выбранных узлов; резервный выход: '+(names[a.fallback]||a.fallback):a.strategy==='roundRobin'?' · Кандидаты, без фиксированного выхода':' · Выбор для новых соединений')):a.balancer_status==='disabled'?'Для отображения выбора примените конфигурацию Xray этой версии.':'Выбор балансировщика пока недоступен.'),el('p',{class:'subtle'},!a.file_matches_core?'Ядро переключается или конфигурация не подтверждена.':a.metrics_status==='available'?'Показания Xray · '+date(a.metrics_read_at)+' · '+(strategyNames[a.strategy]||'—'):'Измерения Xray пока недоступны; задержки не подставляются.'),el('div',{class:'table-wrap outbound-table'},el('table',{},el('thead',{},el('tr',{},...['Узел','Подписка','Протокол','Адрес','Состояние','Задержка','Балансировщик',''].map(t=>el('th',{},t)))),rows)),!visible.length?el('div',{class:'empty'},'Нет подходящих активных узлов'):null);
}
async function refreshOutbounds(){
  if(outboundBusy||!csrf||!state||tab!=='servers'||document.querySelector('dialog[open]'))return;
  outboundBusy=true;
  try{const a=await api('/api/outbounds');if(tab==='servers'&&state){state.active=a;drawOutbounds()}}catch{}finally{outboundBusy=false}
}
function outboundPanel(){
  const search=valueInput('outbound-search',outboundQuery,{type:'search',placeholder:'Название, подписка, адрес, протокол'});
  const sort=select('outbound-sort',[['selected','Выбранные сверху'],['latency','По задержке'],['name','По названию'],['source','По подписке'],['status','По состоянию']],outboundSort);
  search.addEventListener('input',()=>{outboundQuery=search.value;drawOutbounds()});
  sort.addEventListener('change',()=>{outboundSort=sort.value;drawOutbounds()});
  return panel('Активные outbounds',el('div',{},el('div',{class:'outbound-tools'},search,sort,btn('Обновить показатели',refreshOutbounds)),el('div',{id:'outbound-results'}),el('p',{class:'subtle'},'Задержка — результат штатной HTTP-проверки через узел, не ICMP ping. Показываются все узлы текущей конфигурации, включая недоступные. Исключённые из конфига узлы не измеряются. Выбор балансировщика — снимок для новых соединений, не счётчик фактического пользовательского трафика.')));
}
function servers(){
  serverEditing=false;
  let src=el('div',{class:'source-list'}),busy=state.job.state==='building'||!!state.router_transaction;
  if(state.sources.length)for(const s of state.sources){
    let rows=el('tbody',{},s.nodes.map(n=>el('tr',{},el('td',{},n.name),el('td',{},n.protocol.toUpperCase()),el('td',{},n.transport||'—'),el('td',{},n.eligible?pill('Разрешён фильтром','good'):el('span',{class:'muted'},n.reason)))));
    src.append(el('div',{class:'source-item'},el('div',{class:'source-head'},el('div',{},el('h3',{},s.name),el('p',{class:'subtle'},[s.type,s.host,s.count==null?'Не обновлялась':s.selected_count+' / '+s.count+' узлов',s.cached?'Кэш готов':s.type==='HTTPS'?'Нет кэша':''].filter(Boolean).join(' · '))),el('div',{class:'actions'},btn('Обновить',()=>operation(()=>api('/api/sources/refresh',{index:s.index,id:s.id}),'Загрузка подписок запущена'),'secondary mini',busy),btn('Фильтры и выбор',()=>sourceSelection(s),'secondary mini',busy),btn('Изменить',()=>revealSource(s,true),'secondary mini',busy),btn('Показать / копировать',()=>revealSource(s),'secondary mini'),btn('Удалить',()=>{if(confirm('Удалить источник? Рабочий Xray изменится только после сборки и применения.'))operation(()=>api('/api/sources',{mode:'remove',index:s.index,id:s.id}),'Источник удалён. Соберите конфигурацию для применения.')},'danger mini',busy))),el('p',{class:'subtle'},'Обновлено: '+date(s.updated)+(s.error?' · Ошибка: '+s.error+(s.cached?' · Используется сохранённый список':' · Нет сохранённого списка'):'')),s.catalog_stale?el('div',{class:'notice warn'},'Каталог устарел — обновите подписку для проверки Hysteria2 и ручного выбора.'):null,s.exclude_names?.length?el('p',{class:'subtle'},'Исключения: '+s.exclude_names.join(' · ')):null,s.nodes.length?el('details',{},el('summary',{},'Список узлов ('+s.nodes.filter(n=>n.eligible).length+' будут использованы)'),el('div',{class:'table-wrap'},el('table',{},el('thead',{},el('tr',{},...['Название','Протокол','Транспорт','Результат'].map(t=>el('th',{},t)))),rows))):null));
  }else src.append(el('div',{class:'empty'},'Подписки ещё не заданы.'));
  let input=textArea('sources-input','',4);input.placeholder='https://…\nvless://…\nhy2://…';
  let name=valueInput('source-name','',{placeholder:'Необязательно, для одной ссылки',maxlength:120});
  let sform=el('form',{},field('Название источника',name),field('Новые подписки (одна ссылка на строку)',input),field('Операция',select('sources-mode',[['append','Добавить к существующим'],['replace','Заменить все источники']],'append')),el('div',{class:'actions right'},el('button',{class:'primary',type:'submit',disabled:busy},'Сохранить источники')));
  sform.addEventListener('submit',e=>{e.preventDefault();if($('sources-mode').value==='replace'&&!confirm('Заменить сохранённый список источников?'))return;let req={sources:input.value,mode:$('sources-mode').value};if(name.value.trim()&&req.mode==='append')req.name=name.value.trim();operation(()=>api('/api/sources',req),'Источники сохранены. Обновите подписки перед сборкой.')});
  let auto=el('input',{type:'checkbox',checked:state.source_settings.auto_update}),interval=valueInput('source-interval',state.source_settings.interval_seconds/60,{type:'number',min:15,max:10080,step:1});
  let refresh=el('div',{class:'form-grid'},el('label',{class:'check'},auto,'Автоматически обновлять подписки'),field('Интервал (минут)',interval),el('div',{class:'actions'},btn('Сохранить расписание',()=>operation(()=>api('/api/sources/settings',{settings:{auto_update:auto.checked,interval_seconds:Number(interval.value)*60}}),'Расписание сохранено')),btn('Обновить все',()=>operation(()=>api('/api/sources/refresh',{}),'Загрузка подписок запущена'),'primary',busy)));
let bal=el('div',{class:'form-grid'},field('Стратегия',select('bal-strategy',Object.entries(strategyNames),draft.strategy||'leastLoad')),field('Количество лучших узлов',valueInput('bal-expected',draft.expected||1,{type:'number',min:1,max:64})),field('При отказе всех узлов',select('bal-fallback',[['block','Блокировка'],['direct','WAN']],draft.fallback||'block')),field('URL проверки',valueInput('bal-url',draft.probe_url||'https://www.google.com/generate_204')),field('Интервал',valueInput('bal-int',draft.probe_interval||'10s')),field('Таймаут',valueInput('bal-timeout',draft.timeout||'4s')),field('Выборка',valueInput('bal-sampling',draft.sampling||3,{type:'number',min:1,max:20})));let bs=btn('Применить балансировку',()=>{Object.assign(draft,{strategy:$('bal-strategy').value,expected:$('bal-strategy').value==='leastLoad'?Number($('bal-expected').value):1,fallback:$('bal-fallback').value,probe_url:$('bal-url').value,probe_interval:$('bal-int').value,timeout:$('bal-timeout').value,sampling:Number($('bal-sampling').value)});dirty=true;saveDraft(true,'balance')},'primary',policyApplyBusy());bs.id='policy-apply-balance';
$('servers').replaceChildren(outboundPanel(),panel('Источники подписок',el('div',{},src,el('div',{class:'spacer'}),sform)),panel('Обновление подписок',el('div',{},refresh,el('p',{class:'subtle'},'Каждая подписка загружается независимо. При ошибке используется последний сохранённый список. Ручное обновление не переключает Xray; сборка работает без скачивания. Автообновление применяет изменённые снимки после проверки, если все источники имеют кэш.'),el('p',{class:'subtle'},state.job.message||''),btn('Применить пул узлов',()=>build('nodes'),'primary',busy||!!state.router_transaction))),panel('Балансировка',el('div',{},bal,el('div',{class:'spacer'}),policyStatus('balance'),el('div',{class:'actions right'},bs))));
for(const event of ['input','change'])for(const control of $('servers').querySelectorAll('input,textarea,select'))if(!['outbound-search','outbound-sort'].includes(control.id))control.addEventListener(event,()=>{serverEditing=true});
function syncStrategy(){const burst=$('bal-strategy').value==='leastLoad';$('bal-expected').disabled=!burst;$('bal-timeout').disabled=!burst;$('bal-sampling').disabled=!burst}
$('bal-strategy').addEventListener('change',syncStrategy);syncStrategy();drawOutbounds();updatePolicyStatus();}

function rules(){return profile<0?(draft.rules??=[]):(draft.profiles[profile].rules??=[])}
function change(){dirty=true;render()}
function profileData(){if(profile<0)return draft;return draft.profiles[profile]}
// A drop changes only the ordered list in the current draft.
function reorderRule(list,from,to,after=false){
  if(!Number.isInteger(from)||!Number.isInteger(to)||from<0||to<0||from>=list.length||to>=list.length||from===to)return false;
  const destination=to+(after?1:0)-(from<to+(after?1:0)?1:0);
  if(destination===from)return false;
  const [rule]=list.splice(from,1);list.splice(destination,0,rule);return true;
}
let ruleDrag=null;
function ruleDragHandle(list,rule,row){
  const handle=el('span',{class:'rule-drag-handle',draggable:'true',title:'Перетащить правило','aria-hidden':'true'},'⋮⋮');
  const clear=()=>{row.parentElement?.querySelectorAll('.drop-before,.drop-after,.dragging').forEach(e=>e.classList.remove('drop-before','drop-after','dragging'));};
  handle.addEventListener('dragstart',e=>{
    ruleDrag={list,rule};e.dataTransfer.effectAllowed='move';e.dataTransfer.setData('text/plain','xgw-rule');
    row.classList.add('dragging');
  });
  handle.addEventListener('dragend',()=>{clear();ruleDrag=null});
  row.addEventListener('dragover',e=>{
    if(ruleDrag?.list!==list||rules()!==list||ruleDrag.rule===rule)return;
    e.preventDefault();e.dataTransfer.dropEffect='move';
    const bounds=row.getBoundingClientRect(),after=e.clientY>=bounds.top+bounds.height/2;
    row.classList.toggle('drop-after',after);row.classList.toggle('drop-before',!after);
  });
  row.addEventListener('dragleave',e=>{if(!row.contains(e.relatedTarget))row.classList.remove('drop-before','drop-after')});
  row.addEventListener('drop',e=>{
    if(ruleDrag?.list!==list||rules()!==list)return;
    e.preventDefault();
    const bounds=row.getBoundingClientRect(),after=e.clientY>=bounds.top+bounds.height/2;
    const from=list.indexOf(ruleDrag.rule),to=list.indexOf(rule);
    clear();ruleDrag=null;if(reorderRule(list,from,to,after))change();
  });
  return handle;
}
function geoSelector(value,kind){
  const prefix=kind+':',external='ext:'+kind+'.dat:';
  const low=value.toLowerCase();
  if(low.startsWith(prefix))return value.slice(prefix.length);
  if(low.startsWith(external))return value.slice(external.length);
  return null;
}
function geoRuleInput(kind){return $(kind==='geosite'?'rule-domain':'rule-ip')}
function insertGeoSelector(input,kind,selector){
  const values=cleanLines(input.value),value=kind+':'+selector;
  if(!values.some(v=>geoSelector(v,kind)?.toLowerCase()===selector.toLowerCase())){
    input.value=[...values,value].join('\n');return true;
  }
  return false;
}
function geoRuleLinks(kind){
  const input=geoRuleInput(kind),box=$('rule-'+kind+'-links');
  box.replaceChildren(...cleanLines(input.value).map(value=>{
    const selector=geoSelector(value,kind);
    return selector?btn(value,()=>openGeoPicker(kind,selector),'secondary mini geo-link'):null;
  }).filter(Boolean));
}
function openGeoPicker(kind,initial=''){
  const name=kind==='geosite'?'GeoSite':'GeoIP',input=geoRuleInput(kind),limit=50;
  let selector=initial.toLowerCase(),listQuery='',reverseQuery='',detailQuery='',onlyMatch=false,
      offset=0,version=null,sequence=0,loading=false,closed=false,timer=null;
  const d=el('dialog',{class:'geo-picker','aria-label':'Категории '+name});
  const status=el('p',{class:'subtle',role:'status','aria-live':'polite'});
  const tools=el('div',{class:'geo-picker-tools'}),results=el('div',{class:'geo-picker-results'}),footer=el('div',{class:'actions right'});
  const close=()=>d.close();
  d.append(el('div',{class:'dialog-head'},el('h2',{},name+' · выбор категории'),btn('Закрыть',close,'quiet')),
    tools,status,results,footer);
  document.body.append(d);
  d.addEventListener('close',()=>{closed=true;sequence++;clearInterval(timer);d.remove()},{once:true});
  const request=(data)=>api('/api/geo/browse',{kind,...data});
  const setStatus=(text,error=false)=>{status.textContent=text;status.className=error?'notice error':'subtle'};
  function submitInput(label,value,onSearch,placeholder){
    const val=el('input',{type:'search',value,placeholder,maxlength:512});
    val.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();onSearch(val.value.trim())}});
    return el('div',{class:'geo-search-row'},field(label,val),btn('Найти',()=>onSearch(val.value.trim())));
  }
  function drawTools(){
    const children=[];
    if(selector){
      children.push(el('div',{class:'actions'},btn('← Категории',()=>{selector='';detailQuery='';offset=0;drawTools();loadPage()}),
        el('strong',{class:'mono'},kind+':'+selector)));
      children.push(submitInput('Поиск в содержимом',detailQuery,v=>{detailQuery=v;offset=0;loadPage()},kind==='geosite'?'Домен, фрагмент, атрибут':'IP или фрагмент CIDR'));
      if(reverseQuery){
        const check=el('input',{type:'checkbox',checked:onlyMatch});
        check.addEventListener('change',()=>{onlyMatch=check.checked;offset=0;loadPage()});
        children.push(el('label',{class:'check'},check,'Только записи, совпавшие с '+reverseQuery));
      }
    }else{
      children.push(submitInput('Название категории',listQuery,v=>{listQuery=v;reverseQuery='';offset=0;drawTools();loadPage()},'Например, google'));
      children.push(submitInput(kind==='geosite'?'Найти категории по домену':'Найти категории по IP',reverseQuery,v=>{reverseQuery=v;listQuery='';offset=0;drawTools();loadPage()},kind==='geosite'?'www.example.org':'203.0.113.5'));
      if(reverseQuery)children.push(btn('Сбросить обратный поиск',()=>{reverseQuery='';offset=0;drawTools();loadPage()},'quiet'));
    }
    tools.replaceChildren(...children);
  }
  function openCategory(code){selector=code;detailQuery='';onlyMatch=!!reverseQuery;offset=0;drawTools();loadPage()}
  function pagination(data){
    const first=data.total?data.offset+1:0,last=Math.min(data.offset+data.limit,data.total);
    return el('div',{class:'actions geo-pagination'},btn('←',()=>{offset=Math.max(0,offset-limit);loadPage()},'secondary mini',offset===0),
      el('span',{class:'muted'},first+'–'+last+' из '+data.total),
      btn('→',()=>{offset+=limit;loadPage()},'secondary mini',last>=data.total));
  }
  function renderPage(data){
    const tbody=el('tbody');
    if(!selector){
      for(const row of data.items)tbody.append(el('tr',{},el('td',{},btn(row.code,()=>openCategory(row.code),'secondary mini geo-code')),
        el('td',{},row.count),el('td',{},row.reverse?'Флаг reverse_match':'')));
      results.replaceChildren(data.items.length?el('div',{class:'table-wrap geo-scroll'},el('table',{},el('thead',{},el('tr',{},el('th',{},'Категория'),el('th',{},'Записей'),el('th',{},'Особенности'))),tbody)):el('div',{class:'empty'},'Категории не найдены'));
      footer.replaceChildren(pagination(data));return;
    }
    for(const row of data.items)tbody.append(el('tr',{},el('td',{},row.type),el('td',{class:'mono'},row.value),el('td',{},(row.attributes||[]).join(', '))));
    const attrs=el('div',{class:'actions'});
    if(kind==='geosite'&&data.attributes.length){
      const base=data.category.code,current=selector.split('@').slice(1);
      const filter=el('select',{'aria-label':'Добавить фильтр по атрибуту'},el('option',{value:''},'Фильтр по атрибуту…'),
        ...data.attributes.filter(a=>!current.includes(a)).map(a=>el('option',{value:a},'@'+a)));
      filter.addEventListener('change',()=>{if(filter.value){selector=[base,...current,filter.value].join('@');offset=0;drawTools();loadPage()}});
      attrs.append(filter);
      if(current.length)attrs.append(btn('Без фильтра',()=>{selector=base;offset=0;drawTools();loadPage()},'secondary mini'));
    }
    if(kind==='geoip'){
      const inverse=el('input',{type:'checkbox',checked:data.inverse});
      inverse.addEventListener('change',()=>{selector=(inverse.checked?'!':'')+data.category.code;offset=0;drawTools();loadPage()});
      attrs.append(el('label',{class:'check'},inverse,'Инвертировать условие (geoip:!…)'));
    }
    const note=data.inverse?el('p',{class:'notice warn'},'Инверсия условия: таблица показывает записанные CIDR, а не их дополнение.'):null;
    results.replaceChildren(el('p',{class:'subtle'},'В категории '+data.category.count+' записей'),attrs,...(note?[note]:[]),
      data.items.length?el('div',{class:'table-wrap geo-scroll'},el('table',{},el('thead',{},el('tr',{},el('th',{},'Тип'),el('th',{},'Значение'),el('th',{},'Атрибуты'))),tbody)):el('div',{class:'empty'},'Нет записей по заданному фильтру'));
    footer.replaceChildren(pagination(data),btn('Добавить в правило',async()=>{
      if(loading||closed)return;
      const selected=selector,expected=version;
      loading=true;footer.querySelectorAll('button').forEach(b=>b.disabled=true);
      try{
        await request({action:'version',version:expected});
        if(closed||selector!==selected||!$('rule-dialog').open)return;
        insertGeoSelector(input,kind,selected);geoRuleLinks(kind);close();
      }catch(e){if(!closed){version=null;offset=0;setStatus(e.message,true);loading=false;await loadPage()}}
      finally{loading=false}
    },'primary'));
  }
  async function loadPage(){
    const seq=++sequence;
    loading=true;setStatus('Читаем активную Geo-базу…');footer.replaceChildren();results.replaceChildren();
    const action=selector?'records':reverseQuery?'reverse':'categories';
    const params={action,offset,limit,query:selector?detailQuery:listQuery,match:selector?(onlyMatch?reverseQuery:''):reverseQuery};
    if(selector)params.category=selector;
    try{
      const data=await request(params);
      if(closed||seq!==sequence)return;
      if(version&&version!==data.version&&offset){version=data.version;offset=0;return loadPage()}
      version=data.version;
      setStatus((data.generation==='builtin'?'Встроенная база':'Активная база')+(data.sha256?' · SHA256 '+data.sha256.slice(0,12):'')+(data.checked_at?' · '+date(data.checked_at):''));
      renderPage(data);
    }catch(e){if(!closed&&seq===sequence){setStatus(e.message,true);footer.replaceChildren(btn('Повторить',loadPage));}}
    finally{if(seq===sequence)loading=false}
  }
  d.showModal();drawTools();loadPage();
  timer=setInterval(async()=>{
    if(closed||loading)return;
    if(!csrf){d.close();return}
    const seq=sequence;
    try{
      const data=await request({action:'version'});
      if(!closed&&!loading&&seq===sequence&&data.version!==version){version=data.version;offset=0;loadPage()}
    }catch(e){
      if(!closed&&!loading&&seq===sequence){setStatus(e.message,true);footer.replaceChildren(btn('Повторить',loadPage));version=null}
    }
  },8000);
}
function routing(){draft.profiles??=[];draft.rules??=[];if(profile>=draft.profiles.length)profile=-1;
let local=textArea('local-bypass',(draft.local_bypass||[]).join('\n'),8);local.addEventListener('input',()=>{draft.local_bypass=cleanLines(local.value);dirty=true});
let tabs=el('div',{class:'profile-tabs'},btn('Общий профиль',()=>{profile=-1;render()},profile<0?'secondary active':'secondary'),draft.profiles.map((p,i)=>btn(p.name,()=>{profile=i;render()},profile===i?'secondary active':'secondary')),btn('+ Профиль',()=>{draft.profiles.push({name:'Новый профиль '+(draft.profiles.length+1),sources:[],default:'proxy',rules:[bitTorrentBlockRule()]});profile=draft.profiles.length-1;change()},'secondary'));
let profileForm=el('div',{class:'form-grid'});if(profile>=0){let p=draft.profiles[profile],n=valueInput('profile-name',p.name),s=textArea('profile-sources',p.sources.join('\n'),2);n.addEventListener('input',()=>{let old=p.name;p.name=n.value;for(const c of draft.service.clients)if(c.profile===old)c.profile=p.name;dirty=true});s.addEventListener('input',()=>{p.sources=cleanLines(s.value);dirty=true});profileForm.append(field('Название',n),field('IP управляемых устройств / подсети',s),btn('Удалить профиль',()=>{if(confirm('Удалить этот профиль из черновика?')){for(const c of draft.service.clients)if(c.profile===p.name)c.profile=null;draft.profiles.splice(profile,1);profile=-1;change()}},'danger'))}let def=outSelect('policy-default',profileData().default||'proxy');def.addEventListener('change',()=>{profileData().default=def.value;dirty=true});profileForm.append(field('Выход по умолчанию',def));
let body=el('tbody');rules().forEach((r,i)=>{let enabled=el('input',{type:'checkbox',checked:r.enabled!==false,'aria-label':'Правило '+(i+1)});enabled.addEventListener('change',()=>{r.enabled=enabled.checked;change()});let fields=el('div',{class:'row-detail'});for(const k of ['domain','ip','sourceIP','port','network','protocol'])if(r[k])fields.append(el('div',{},el('strong',{},({domain:'DOMAIN',ip:'IP',sourceIP:'SRC',port:'PORT',network:'NET',protocol:'PROTO'})[k]),Array.isArray(r[k])?r[k].map((value,j)=>{const kind=k==='domain'?'geosite':k==='ip'?'geoip':null,selector=kind&&geoSelector(value,kind);return el('span',{},j?' · ':'',selector?btn(value,()=>{editRule(i);openGeoPicker(kind,selector)},'quiet mini geo-link'):value)}):r[k]));
let controls=el('div',{class:'row-controls'},btn('↑',()=>{[rules()[i-1],rules()[i]]=[rules()[i],rules()[i-1]];change()},'secondary mini',i===0),btn('↓',()=>{[rules()[i+1],rules()[i]]=[rules()[i],rules()[i+1]];change()},'secondary mini',i===rules().length-1),btn('Изм.',()=>editRule(i),'secondary mini'),btn('Копия',()=>{rules().splice(i+1,0,structuredClone(r));change()},'secondary mini'),btn('×',()=>{if(confirm('Удалить правило?')){rules().splice(i,1);change()}},'danger mini'));
const row=el('tr',{class:r.enabled===false?'disabled':''},el('td',{},enabled),el('td',{},i+1),el('td',{},fields,r.comment?el('div',{class:'comment'},r.comment):null),el('td',{},pill(names[r.out],r.out)),el('td',{},controls));row.firstChild.prepend(ruleDragHandle(rules(),r,row));body.append(row)});
let table=rules().length?el('div',{class:'table-wrap'},el('table',{},el('thead',{},el('tr',{},...['Вкл.','№','Условия / комментарий','Выход','Действия'].map(t=>el('th',{},t)))),body)):el('div',{class:'empty'},'Нет дополнительных правил. Применяется выход по умолчанию.');
let grid=el('div',{class:'catalog'});for(const [name,kind,values]of catalog){let details=el('details',{},el('summary',{},'Состав'),el('p',{},values.join(' · ')));grid.append(el('div',{class:'catalog-item'},el('h3',{},name),details,el('div',{class:'actions'},kind==='protocol'?btn('+ Блокировка',()=>{rules().unshift(bitTorrentBlockRule());change()},'secondary mini'):[btn('+ WAN',()=>addCatalog(name,kind,values,'direct'),'secondary mini'),btn('+ Прокси',()=>addCatalog(name,kind,values,'proxy'),'secondary mini')])))}
let importInput=el('input',{type:'file',accept:'application/json,.json',id:'policy-import',hidden:''});importInput.addEventListener('change',async()=>{try{let f=importInput.files[0];if(!f||f.size>256*1024)throw Error('Файл слишком большой');let data=JSON.parse(await f.text());if(!data||typeof data!=='object'||Array.isArray(data))throw Error('Неверная политика');await api('/api/policy',{policy:data});dirty=false;await load(true);message('Политика импортирована в черновик')}catch(e){message(e.message,'error')}});
$('routing').replaceChildren(panel('Локальные сети напрямую',el('div',{},el('p',{class:'muted'},'Исключения до всех правил. Любую сеть можно изменить или удалить. Удалённые сети обрабатываются обычными правилами.'),field('Сети / IP (по одному на строку)',local),el('p',{class:'subtle'},'Список можно оставить пустым. Адреса самого шлюза, link-local и multicast не туннелируются; IPv6 на RouterOS пока не перехватывается.'),[...(draft.rules||[]),...draft.profiles.flatMap(p=>p.rules||[])].some(r=>r.enabled!==false&&r.out==='direct'&&r.ip?.includes('geoip:private'))?el('div',{class:'notice warn'},'В правилах есть direct для geoip:private. Чтобы отправить частную подсеть в VLESS, проверьте и это правило.'):null),el('div',{class:'actions'},btn('Вернуть список по умолчанию',()=>{draft.local_bypass=[...state.locals];change()}),btn('Подготовить RouterOS',prepareRouter,'primary',!!state.router_transaction))),panel('Профили устройств',el('div',{},tabs,profileForm)),panel('Правила · '+(profile<0?'общий профиль':draft.profiles[profile].name),el('div',{},table,el('p',{class:'subtle'},'Первое совпадение сверху вниз. Перетащите правило за ⋮⋮ или используйте стрелки. После списка — выбранный выход по умолчанию.')),btn('+ Добавить правило',()=>editRule(-1),'primary')),panel('Каталог ресурсов',el('div',{},el('p',{class:'subtle'},'Базовый каталог, не исчерпывающий список. Добавление создаёт обычное правило в текущем профиле.'),grid)),el('div',{class:'policy-footer'},policyStatus('routing'),el('div',{class:'actions right'},importInput,btn('Импорт JSON',()=>importInput.click()),btn('Экспорт JSON',()=>downloadJSON(draft,'policy.json')),btn('Сбросить черновик',()=>{if(confirm('Вернуть исходную политику?'))operation(async()=>{await api('/api/policy/reset',{});dirty=false;profile=-1},'Черновик сброшен')}),btn('Сохранить черновик',saveDraft),el('button',{id:'policy-apply-routing',class:'primary',type:'button',on:()=>saveDraft(true,'routing'),disabled:policyApplyBusy()},'Применить правила Xray'))));updatePolicyStatus()}
function addCatalog(name,kind,values,out){rules().push({[kind]:values.slice(),out,enabled:true,comment:name});change()}
function editRule(i){editing=i;let r=i>=0?rules()[i]:{out:'proxy',enabled:true};$('rule-title').textContent=i>=0?'Редактирование правила':'Новое правило';$('rule-out').value=r.out;$('rule-network').value=r.network||'';for(const protocol of ruleProtocols)$('rule-protocol-'+protocol).checked=(r.protocol||[]).includes(protocol);for(const [id,key]of [['rule-domain','domain'],['rule-ip','ip'],['rule-source','sourceIP']])$(id).value=(r[key]||[]).join('\n');$('rule-port').value=r.port||'';$('rule-comment').value=r.comment||'';$('rule-enabled').checked=r.enabled!==false;$('rule-source-label').hidden=profile>=0;for(const kind of ['geosite','geoip'])geoRuleLinks(kind);$('rule-dialog').showModal()}
for(const kind of ['geosite','geoip']){
  $('rule-'+kind).addEventListener('click',()=>openGeoPicker(kind));
  geoRuleInput(kind).addEventListener('input',()=>geoRuleLinks(kind));
}
$('rule-cancel').addEventListener('click',()=>$('rule-dialog').close());
$('rule-form').addEventListener('submit',e=>{e.preventDefault();let r={out:$('rule-out').value,enabled:$('rule-enabled').checked,comment:$('rule-comment').value};for(const [id,k]of [['rule-domain','domain'],['rule-ip','ip'],['rule-source','sourceIP']]){if(k==='sourceIP'&&profile>=0)continue;let vals=cleanLines($(id).value);if(vals.length)r[k]=vals}for(const [id,k]of [['rule-port','port'],['rule-network','network']])if($(id).value.trim())r[k]=$(id).value.trim();const protocols=ruleProtocols.filter(p=>$('rule-protocol-'+p).checked);if(protocols.length)r.protocol=protocols;if(!['domain','ip','sourceIP','port','network','protocol'].some(k=>k in r)){alert('Укажите хотя бы одно условие');return}if(editing<0)rules().push(r);else rules()[editing]=r;$('rule-dialog').close();change()});
const policyFeedback={};
let policyPollBusy=false;
function latestPolicyOperation(scope){
  return Object.values(state?.operations||{}).filter(x=>x.scope===scope).at(-1)||null;
}
function policyView(scope){
  const local=policyFeedback[scope];
  if(local?.sending)return {state:'building',message:'Сохранение настроек…'};
  if(local?.error)return {state:'failed',message:local.error};
  if(local?.id)return (local.pending?local.result:state?.operations?.[local.id]||local.result)||{state:'building',message:local.connectionError||'Ожидаем результат проверки Xray…'};
  return latestPolicyOperation(scope);
}
function policyApplyBusy(){
  return !!state?.router_transaction||state?.job?.state==='building'||Object.values(policyFeedback).some(x=>x.sending||x.pending);
}
function updatePolicyStatus(){
  for(const scope of ['routing','balance','xray']){
    const box=$('policy-status-'+scope),button=$('policy-apply-'+scope);
    const job=policyView(scope);
    if(box){
      box.hidden=!job;
      if(job){
        const busy=job.state==='building',ok=job.state==='ready'&&job.applied===true;
        box.className='notice policy-result '+(busy?'pending':ok?'success':job.state==='failed'?'error':'warn');
        const title=busy?'В работе':ok?'Применено':job.state==='failed'?'Не применено':'Требуется действие';
        const content=el('div',{class:'status-line'},pill(title,busy?'warn':ok?'good':job.state==='failed'?'block':'warn'),el('span',{},job.message||''));
        box.replaceChildren(content);
      }
    }
    if(button)button.disabled=policyApplyBusy();
  }
}
function policyStatus(scope){
  return el('div',{id:'policy-status-'+scope,role:'status','aria-live':'polite',class:'notice policy-result',hidden:''});
}
async function pollPolicyOperations(force=false){
  if(policyPollBusy||!csrf||!state)return;
  if(!force&&!Object.values(policyFeedback).some(x=>x.pending)&&!['routing','balance','xray'].some(scope=>latestPolicyOperation(scope)?.state==='building')&&!(state.job?.state==='building'&&['routing','servers'].includes(tab)))return;
  policyPollBusy=true;
  try{
    const next=await api('/api/state');state=next;
    for(const entry of Object.values(policyFeedback)){
      if(!entry.pending||!entry.id)continue;
      entry.connectionError=null;
      const result=next.operations?.[entry.id];
      if(result){entry.result=result;entry.pending=result.state==='building';}
      else{entry.pending=false;entry.error='Статус этой операции утрачен (возможен перезапуск панели). Проверьте раздел «Конфигурации».';}
    }
    $('build-top').disabled=policyApplyBusy();
  }catch(e){
    for(const entry of Object.values(policyFeedback))if(entry.pending){entry.connectionError='Связь с панелью потеряна. Повторяем проверку…';entry.result={state:'building',message:entry.connectionError};}
  }finally{policyPollBusy=false;updatePolicyStatus();}
}
async function saveDraft(apply=false,scope='xray'){
  if(apply!==true){
    try{await api('/api/policy',{policy:draft,apply:false,scope});dirty=false;message('Черновик сохранён. Активная конфигурация не изменена.');await load(true)}catch(e){message(e.message,'error')}
    return;
  }
  if(policyApplyBusy())return;
  const snapshot=structuredClone(draft);
  const entry={sending:true,pending:false,id:null,result:null,error:null};
  policyFeedback[scope]=entry;updatePolicyStatus();
  try{
    const response=await api('/api/policy',{policy:snapshot,apply:true,scope});
    if(JSON.stringify(draft)===JSON.stringify(snapshot))dirty=false;
    entry.sending=false;
    if(!response.operation_id){entry.error='Настройки сохранены, но запуск Xray не подтверждён. Проверьте «Конфигурации».';return;}
    entry.id=response.operation_id;entry.pending=true;
    await pollPolicyOperations(true);
  }catch(e){entry.error=e.message;message(e.message,'error')}
  finally{entry.sending=false;updatePolicyStatus();}
}
function downloadJSON(obj,name){let u=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)+'\n'],{type:'application/json'}));let a=el('a',{href:u,download:name});a.click();URL.revokeObjectURL(u)}
function geoIndexText(g){
  return g.indexing?'Индексация '+g.indexing.kind+' · с '+date(g.indexing.started_at):g.index_error||'Индексация не выполняется';
}
setInterval(async()=>{
  if(tab!=='geo'||!csrf||!$('geo-index-status'))return;
  try{
    const next=await api('/api/state');
    if(tab==='geo'&&$('geo-index-status')){
      $('geo-index-status').textContent=geoIndexText(next.geo);
      if($('geo-refresh'))$('geo-refresh').disabled=['checking','indexing','activating'].includes(next.geo.state);
    }
  }catch{}
},5000);
function geo(){let g=state.geo,s=state.settings;let cards=el('div',{class:'grid two'});for(const k of ['geoip','geosite']){let f=g.files?.[k]||{},status=f.checksum||'нет данных';cards.append(panel(k==='geoip'?'GeoIP':'GeoSite',el('div',{class:'facts'},fact('Размер',mib(f.size)),fact('SHA256',f.sha256),fact('Проверено',date(f.checked_at)),fact('Результат',f.validation),fact('Тестовый тег',f.test_tag)),pill(status,status==='verified'?'good':'warn')))}
let grid=el('div',{class:'form-grid'},field('Интервал (секунд)',valueInput('geo-int',s.interval_seconds,{type:'number',min:60,max:604800})),el('label',{class:'check'},el('input',{type:'checkbox',id:'geo-auto',checked:s.auto_update}),'Автоматическое обновление'));for(const k of ['geoip','geosite']){grid.append(el('div',{class:'wide'},el('h3',{},k==='geoip'?'GeoIP':'GeoSite')),el('label',{class:'wide'},'URL базы',valueInput(k+'-url',s[k].url)),el('label',{class:'wide'},'URL SHA256 (пусто — без суммы)',valueInput(k+'-checksum',s[k].checksum_url)),field('Тестовый тег',valueInput(k+'-tag',s[k].test_tag)))}
let save=btn('Сохранить настройки',()=>{let settings={auto_update:$('geo-auto').checked,interval_seconds:Number($('geo-int').value)};for(const k of ['geoip','geosite'])settings[k]={url:$(k+'-url').value.trim(),checksum_url:$(k+'-checksum').value.trim()||null,test_tag:$(k+'-tag').value.trim()};if(Object.values(settings).some(v=>v?.checksum_url===null)&&!confirm('Хотя бы один источник без проверяемой контрольной суммы. Продолжить?'))return;operation(()=>api('/api/geo/settings',{settings}),'Настройки сохранены. Действуют при следующей проверке.')},'primary',!state.settings_editable);
$('geo').replaceChildren(cards,panel('Обновление',el('div',{},el('div',{class:'facts'},fact('Активная генерация',g.active),el('div',{id:'geo-index-status',class:'fact'},geoIndexText(g)),fact('Последняя попытка',date(g.last_attempt)),fact('Последний успех',date(g.last_success)),fact('Результат',g.last_result),fact('Ошибка',g.last_error||'Нет')),el('p',{class:'subtle'},'Базы меняются только после проверки. При изменении — короткий перезапуск Xray.' )),el('button',{id:'geo-refresh',type:'button',class:'primary',disabled:['checking','indexing','activating'].includes(g.state),on:()=>operation(()=>api('/api/geo/refresh',{}),'Запрос на обновление отправлен')},'Обновить сейчас')),panel('Источники и расписание',el('div',{},state.settings_error?el('p',{class:'error'},state.settings_error):null,grid,el('div',{class:'actions right spacer-top'},save))))}
async function previewRsc(release,filename){
  try{
    let response=await fetch('/api/download/'+release+'/'+filename,{credentials:'same-origin',cache:'no-store'});
    if(!response.ok)throw Error('Не удалось открыть RSC');
    let content=await response.text();
    let d=el('dialog',{},el('div',{class:'dialog-head'},el('h2',{},filename)));
    let t=textArea('rsc-preview',content,18);t.readOnly=true;
    let copy=btn('Копировать',async()=>{try{await navigator.clipboard.writeText(t.value);copy.textContent='Скопировано'}catch{t.focus();t.select();copy.textContent='Нажмите Ctrl+C'}},'primary');
    d.append(t,el('div',{class:'spacer'}),el('div',{class:'actions right'},copy,btn('Закрыть',()=>d.close())));
    d.addEventListener('close',()=>d.remove(),{once:true});document.body.append(d);d.showModal();
  }catch(e){message(e.message,'error')}
}
function codeStep(item,filename,title,description){
  const t=textArea('', 'Загрузка команд…', 7);t.readOnly=true;
  const copy=btn('Копировать',async()=>{try{await navigator.clipboard.writeText(t.value);copy.textContent='Скопировано'}catch{t.focus();t.select();copy.textContent='Нажмите Ctrl+C'}},'secondary',true);
  fetch('/api/download/'+item.release+'/'+filename,{credentials:'same-origin',cache:'no-store'}).then(r=>{if(!r.ok)throw Error();return r.text()}).then(v=>{t.value=v;copy.disabled=false}).catch(()=>{t.value='Не удалось загрузить команды. Обновите страницу.'});
  return el('div',{class:'apply-step'},el('h3',{},title),el('p',{class:'subtle'},description),t,el('div',{class:'actions right'},copy));
}
function routerWorkflow(){
  if(state.mode!=='tproxy')return null;
  const r=state.router_candidate,tx=state.router_transaction,l=state.latest,busy=state.job.state==='building';
  const parts=[el('div',{class:'facts'},fact('Подтверждённая генерация',state.confirmed),fact('Требуемая генерация',state.router_desired_generation)),
    pill(state.router_matches_settings?'Правила RouterOS не изменились':'Требуется применение RouterOS',state.router_matches_settings?'good':'warn')];
  if(!tx){
    if(!state.confirmed)parts.push(el('div',{class:'notice warn'},'Первый запуск: сначала проверьте и создайте базовый контур RouterOS.',el('div',{class:'actions spacer-top'},btn('Открыть мастер RouterOS',bootstrapWizard,'primary'))));
    parts.push(el('p',{class:'subtle'},'Локальные IP-сети и список обслуживаемых клиентов. Подписки и балансировщик не требуют этих команд.'),
      btn('Сформировать команды RouterOS',prepareRouter,'primary',busy));
    if(r?.current){parts.push(el('p',{class:'subtle'},r.router_changes?'Будут изменены правила MikroTik.':'Правила MikroTik уже соответствуют плану.'),
      r.needs_xray?el('p',{class:'notice warn'},'Связанные правила Xray требуют проверки. Действующий пул и балансировщик сохраняются, если начальная конфигурация уже подтверждена.'):null,
      r.router_changes||r.needs_xray?btn('Начать применение',()=>operation(()=>api('/api/router/begin',{release:r.release}),'Начата настройка RouterOS'),'primary',busy):null)}
  }else if(r&&tx.release===r.release){
    if(tx.phase==='started'||tx.phase==='prepared'){
      if(r.router_changes){
        parts.push(codeStep(r,'router-prepare.rsc','1. Отключить перенаправление','Вставьте весь блок в Terminal MikroTik. Gate отключится; сбросятся только соединения XGW.'),codeStep(r,'router-policy.rsc','2. Установить новые правила','Вставьте весь блок в Terminal MikroTik. Если терминал сообщает об ошибке, не продолжайте.'));
      }
      if(tx.phase==='prepared'&&l?.scope==='router'&&l.router_release===r.release&&state.draft_matches_latest&&!busy){
        parts.push(el('p',{class:'notice warn'},'Кандидат Xray готов. Проверьте предупреждения, затем подтвердите переключение.'),btn('Применить проверенный Xray',()=>operation(()=>api('/api/apply',{release:l.release,router_ack:true}),'Переключение запущено'),'primary'));
      }else parts.push(btn(r.router_changes?'3. Правила установлены — проверить Xray':'Проверить связанные правила Xray',()=>operation(()=>api('/api/router/prepared',{release:r.release}),'Проверка связанного Xray запрошена'),'primary',busy));
    }
    if(tx.phase==='ready'){
      parts.push(el('p',{class:'notice'},'Xray готов. Если изменился только список клиентов, ядро не перезапускалось.'));
      if(r.router_changes&&r.files.includes('router-enable.rsc'))parts.push(codeStep(r,'router-enable.rsc','4. Включить обслуживание клиентов','Вставьте весь блок в Terminal MikroTik и проверьте свежие соединения выбранных клиентов.'));
      else if(r.router_changes)parts.push(el('p',{class:'subtle'},'Режим выключен или нет выбранных клиентов — gate оставляем отключённым.'));
      parts.push(btn('Подтвердить применение',()=>{if(confirm('Подтверждаю, что RouterOS настроен и трафик проверен.'))operation(()=>api('/api/router/confirm',{release:r.release,ack:true}),'RouterOS подтверждён')},'primary',busy));
    }
    parts.push(el('details',{},el('summary',{},'Отмена / восстановление RouterOS'),codeStep(r,'router-disable.rsc','Отключить XGW','Выполните в Terminal MikroTik, прежде чем отменять настройку.'),r.files.includes('router-rollback.rsc')?codeStep(r,'router-rollback.rsc','Вернуть предыдущие правила','Gate останется отключённым. Проверьте состояние перед повторной настройкой.'):null,btn('Gate отключён — отменить настройку',()=>{if(confirm('Gate отключён. Подтверждение RouterOS будет сброшено до следующей настройки.'))operation(()=>api('/api/router/abort',{release:r.release,ack:true}),'Настройка отменена. Gate должен оставаться выключенным.')},'danger',busy)));
  }
  if(r&&!tx)parts.push(el('details',{},el('summary',{},'Файлы RouterOS'),el('div',{class:'download-list'},r.files.map(f=>el('a',{class:'button secondary',href:'/api/download/'+r.release+'/'+f,download:f},f)))));
  return panel('RouterOS',el('div',{class:'workflow'},parts));
}
function releases(){
  const l=state.latest,job=state.job,tx=state.router_transaction,busy=job.state==='building';
  const activeSHA=state.mode==='tproxy'?l?.config_sha256:l?.socks_config_sha256;
  const applied=l&&state.active.sha256===activeSHA&&state.geo.core_ready;
  const content=[el('div',{class:'facts'},fact('Активная конфигурация',state.active.sha256),fact('Пул узлов',state.active_sources_match?'Применён':'Отличается от черновика'),fact('Правила и балансировка',state.xray_matches_settings?'Применены':'Есть неприменённые настройки')),
    el('div',{class:'actions'},btn('Применить пул',()=>build('nodes'),'secondary',busy||!!tx),btn('Применить настройки Xray',()=>build('xray'),'primary',busy||!!tx)),
    el('p',{class:'subtle'},'Используется подтверждённый контур RouterOS. Не применяются изменения LAN и вынесенных IP-сетей.')];
  if(l){content.push(el('div',{class:'facts'},fact('Последний кандидат',l.release),fact('Проверено',date(l.validated_at)),fact('Узлы',l.nodes)),pill(applied?'Кандидат работает':'Кандидат не применён',applied?'good':'warn'),
    l.source_warnings?.length?el('div',{class:'notice warn'},'Подписки: '+l.source_warnings.map(w=>'№'+w.index+' — '+(w.state==='cached'?'последний сохранённый список':'нет кэша, не включена')).join('; ')):null);
    if(!applied&&l.scope!=='router'&&state.draft_matches_latest&&!tx){
      if(l.scope==='full'&&state.mode==='tproxy'&&l.router_generation!==state.confirmed)content.push(el('p',{class:'notice warn'},'Для начальной настройки используйте контур RouterOS ниже.'));
      else content.push(btn('Применить кандидат Xray',()=>operation(()=>api('/api/apply',{release:l.release}),'Переключение запущено'),'primary',busy||dirty));
    }
    content.push(el('details',{},el('summary',{},'Файлы конфигурации Xray'),el('div',{class:'download-list'},l.files.filter(f=>!f.endsWith('.rsc')&&f!=='router-plan.json').map(f=>el('a',{class:'button secondary',href:'/api/download/'+l.release+'/'+f,download:f},f)))));
  }
  if(!state.confirmed&&state.mode==='tproxy')content.push(el('div',{class:'notice warn'},'Начальная настройка XGW не завершена.',el('div',{class:'actions spacer-top'},btn('Продолжить мастер',bootstrapWizard,'primary'))));
  $('releases').replaceChildren(panel('Последняя операция',el('div',{class:'status-line'},pill(busy?'В работе':job.state==='failed'?'Ошибка':'Готово',busy?'warn':job.state==='failed'?'block':'good'),el('p',{},job.message||'Нет активной операции'))),panel('Xray',el('div',{class:'workflow'},content)),routerWorkflow()||el('div',{hidden:''}));
}
async function saveBeforeBuild(){if(dirty){await api('/api/policy',{policy:draft});dirty=false}}
async function prepareRouter(){try{if(state.mode==='tproxy'&&!state.confirmed){bootstrapWizard();return}await saveBeforeBuild();await api('/api/router/plan',{});tab='releases';message('План RouterOS подготовлен. Xray не изменялся.');await load()}catch(e){message(e.message,'error')}}
async function build(scope='xray'){try{if(typeof scope!=='string')scope='xray';await saveBeforeBuild();if(!state.has_active_policy&&state.mode==='socks')scope='full';if(!state.confirmed&&state.mode==='tproxy'){bootstrapWizard();return}await api('/api/build',{scope});tab='releases';message('Проверка Xray запущена');await load()}catch(e){message(e.message,'error')}}
function switchTab(k){if(tab==='servers'&&k!=='servers'){/* Settings are explicitly saved; inputs are not auto-applied. */}tab=k;render()}
$('nav').addEventListener('click',e=>{let b=e.target.closest('button[data-tab]');if(b)switchTab(b.dataset.tab)});
$('reload').addEventListener('click',()=>operation(()=>Promise.resolve(),'Статус обновлён'));
$('build-top').addEventListener('click',build);
$('page-action').addEventListener('click',()=>{if(tab==='updates')checkUpdates()});
$('logout').addEventListener('click',async()=>{try{await api('/api/logout',{})}catch{}draft=null;dirty=false;trafficData=null;updateResult=null;login()});
$('login-form').addEventListener('submit',async e=>{e.preventDefault();try{const r=await api('/api/login',{password:$('password').value});$('password').value='';csrf=r.csrf;$('login').hidden=true;$('app').hidden=false;await load(true);maybeStartWizard()}catch(e){$('password').value='';login(e.message)}});
(async()=>{try{csrf=(await api('/api/session')).csrf;$('login').hidden=true;$('app').hidden=false;await load(true);maybeStartWizard()}catch{login()}})();
// Poll only monitoring pages, never replace partially edited forms.
setInterval(async()=>{if(!csrf||!state||document.querySelector('dialog[open]')||document.activeElement?.matches('input,textarea,select')||!['overview','releases'].includes(tab))return;try{await load()}catch{}},5000);

setInterval(refreshOutbounds,8000);
setInterval(()=>pollPolicyOperations(),2500);

setInterval(async()=>{
  if(!csrf||!state||tab!=='servers'||serverEditing||catalogPollBusy||document.querySelector('dialog[open]'))return;
  catalogPollBusy=true;
  try{
    const next=await api('/api/state');
    if(tab==='servers'&&!serverEditing&&!document.querySelector('dialog[open]')&&(JSON.stringify(next.sources)!==JSON.stringify(state.sources)||JSON.stringify(next.job)!==JSON.stringify(state.job)||next.active_matches_settings!==state.active_matches_settings||next.active_sources_match!==state.active_sources_match||JSON.stringify(next.router_transaction)!==JSON.stringify(state.router_transaction))){
      state=next;if(!dirty)draft=structuredClone(state.policy);$('build-top').disabled=state.job.state==='building'||!!state.router_transaction;servers();
    }
  }catch{}finally{catalogPollBusy=false}
},8000);
