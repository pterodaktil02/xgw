#!/usr/bin/env python3
"""Apply XGW 0.8.2 changes to the tested v0.8.1 working tree. No git push."""
from pathlib import Path
import re
import sys

root = Path.cwd()
staged = {}

def read(name):
    if name not in staged:
        staged[name] = (root / name).read_text()
    return staged[name]

def replace(name, old, new):
    s = read(name)
    if s.count(old) != 1:
        raise SystemExit(f"Anchor mismatch in {name}: {old[:120]!r}; no files written")
    staged[name] = s.replace(old, new, 1)

# Existing tested auto-discovery is preserved. Only management rules change.
install = read("install.rsc")
if ":local xgwCheckOnly false" not in install or 'xgwSuffix "/xgw-pilot-0.8.1-arm64.tar"' not in install:
    raise SystemExit("Expected the tested 0.8.1 automatic installer; no files written")
replace("install.rsc", '    :local oldF [/ip firewall filter find]',
        '    :local xgwNotWAN ("!" . $xgwWAN)\n    :local oldF [/ip firewall filter find]')
replace("install.rsc", '    /ip firewall filter add chain=forward action=accept connection-state=new,established,related src-address=172.31.255.2',
        '    /ip firewall filter add chain=forward action=drop in-interface-list=$xgwWAN out-interface=bridge-xgw dst-address=172.31.255.2 protocol=tcp dst-port=8443 comment="XGW-PANEL WAN drop"\n'
        '    /ip firewall filter add chain=forward action=accept connection-state=new,established,related src-address=172.31.255.2')
replace("install.rsc", 'in-interface=bridge-xgw out-interface=$xgwLAN comment="XGW-PANEL management return"',
        'in-interface=bridge-xgw out-interface-list=$xgwNotWAN comment="XGW-PANEL management return"')
replace("install.rsc", 'in-interface=$xgwLAN out-interface=bridge-xgw comment="XGW-PANEL management inbound"',
        'in-interface-list=$xgwNotWAN out-interface=bridge-xgw comment="XGW-PANEL management inbound"')
replace("install.rsc", 'chain=prerouting action=accept in-interface=$xgwLAN src-address-list=XGW-MGMT',
        'chain=prerouting action=accept in-interface-list=$xgwNotWAN src-address-list=XGW-MGMT')
replace("install.rsc", 'chain=dstnat action=dst-nat in-interface=$xgwLAN src-address-list=XGW-MGMT',
        'chain=dstnat action=dst-nat in-interface-list=$xgwNotWAN src-address-list=XGW-MGMT')

# Change password: current password, same-origin and CSRF, rotate session.
replace("web-panel.py", '    def logout(self,sid):\n',
'''    def change_password(self,sid,ip,current,new):
        if not isinstance(new,str) or not 8<=len(new)<=256:
            raise Fault(400,"Пароль должен содержать от 8 до 256 символов")
        with self.lock:
            now=time.monotonic()
            item=self.sessions.get(sid);record=self.record()
            if not item or not record or item["expires"]<=now or item["revision"]!=record["revision"]:
                raise Fault(401,"Войдите в панель")
            self.attempts={k:[t for t in v if now-t<60] for k,v in self.attempts.items() if any(now-t<60 for t in v)}
            if len(self.attempts.get(ip,[]))>=5 or sum(map(len,self.attempts.values()))>=30:
                raise Fault(429,"Повторите через минуту")
            self.attempts.setdefault(ip,[]).append(now)
            if not password_ok(record,current): raise Fault(400,"Неверный текущий пароль")
            new_record=password_record(new)
            atomic(self.state/"auth.json",new_record)
            (self.state/"install-password.txt").unlink(missing_ok=True)
            self.attempts.pop(ip,None)
            new_sid=secrets.token_urlsafe(32)
            item={"csrf":secrets.token_urlsafe(32),"expires":now+8*3600,"revision":new_record["revision"]}
            self.sessions={new_sid:item}
            return new_sid,item
    def logout(self,sid):
''')
replace("web-panel.py", '            if route=="/api/logout":\n',
'''            if route=="/api/password":
                new_sid,item=self.server.auth.change_password(sid,self.client_address[0],data.get("current"),data.get("new"))
                return self.js(200,{"csrf":item["csrf"]},{"Set-Cookie":"xgw_session="+new_sid+"; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"})
            if route=="/api/access/plan":
                networks=management_plan_networks(data.get("networks"),self.client_address[0])
                return self.js(200,{"command":management_access_rsc(networks)})
            if route=="/api/logout":
''')
replace("web-panel.py", '                if route=="/api/session": return self.js(200,{"csrf":session["csrf"]})',
'''                if route=="/api/session": return self.js(200,{"csrf":session["csrf"]})
                if route=="/api/access":
                    return self.js(200,{"networks":[str(n) for n in self.server.allowed],"client":self.client_address[0]})''')
replace("web-panel.py", 'New XGW password (12-256 characters): ', 'New XGW password (8-256 characters): ')
replace("web-panel.py", 'if not 12<=len(password)<=256', 'if not 8<=len(password)<=256')

# RSC is generated only for canonical private ranges, from an authenticated session.
# It is executed manually on RouterOS with gate disabled and container stopped.
helper = r'''def management_plan_networks(raw,client):
    if not isinstance(raw,list) or not 1<=len(raw)<=64 or any(not isinstance(x,str) or len(x)>32 for x in raw):
        raise Fault(400,"Укажите от 1 до 64 приватных IPv4 CIDR")
    private=[ipaddress.IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]
    networks=[]
    try:
        for value in raw:
            if "/" not in value: raise ValueError()
            n=ipaddress.IPv4Network(value,strict=True)
            if not any(n.subnet_of(p) for p in private): raise ValueError()
            if str(n) not in networks: networks.append(str(n))
        ip=ipaddress.IPv4Address(client)
    except ValueError:
        raise Fault(400,"Допустимы только канонические приватные IPv4 CIDR")
    if not any(ip in ipaddress.IPv4Network(n) for n in networks):
        raise Fault(400,"Список должен сохранять доступ с текущего IP")
    return networks

def management_access_rsc(networks):
    # All interpolated values are canonical CIDRs validated above.
    return r"""{
  :local wanted [:toarray "__NETWORKS__"]
  :onerror accessError in={
    :local ct [/container find where name="xgw-pilot"]
    :local env [/container envs find where list="XGW" and key="XGW_WEB_ALLOW"]
    :if (([:len $ct] != 1) || ([:len $env] != 1)) do={ :error "Expected standard XGW container and env" }
    :if ([/container get $ct stopped] != true) do={ :error "Stop the XGW container first" }
    :if ([:len [/ip firewall mangle find where comment="XGW-TEST gate" and disabled=no]] > 0) do={ :error "Disable XGW gate first" }
    :local wanAllow [/ip firewall filter find where comment="XGW-PILOT WAN allow" and chain=forward and action=accept and disabled=no]
    :local inbound [/ip firewall filter find where comment="XGW-PANEL management inbound" and chain=forward and action=accept]
    :local outbound [/ip firewall filter find where comment="XGW-PANEL management return" and chain=forward and action=accept]
    :local nat [/ip firewall nat find where comment="XGW-PANEL LAN HTTPS" and chain=dstnat and action=dst-nat]
    :local pbr [/ip firewall mangle find where comment="XGW-PANEL management PBR bypass" and chain=prerouting and action=accept]
    :if (([:len $wanAllow] != 1) || ([:len $inbound] != 1) || ([:len $outbound] != 1) || ([:len $nat] != 1) || ([:len $pbr] != 1)) do={ :error "Expected XGW management firewall rules" }
    :local wan [:tostr [/ip firewall filter get $wanAllow out-interface-list]]
    :local wl [/interface list find where name=$wan]
    :if ([:len $wl] != 1) do={ :error "WAN list not found" }
    :if (([:len [:tostr [/interface list get $wl include]]] > 0) || ([:len [:tostr [/interface list get $wl exclude]]] > 0) || ([:len [/interface list member find where list=$wan]] = 0)) do={ :error "Expected nonempty flat WAN list" }
    :local notWan ("!" . $wan)
    :local drop [/ip firewall filter find where comment="XGW-PANEL WAN drop"]
    :if ([:len $drop] > 1) do={ :error "Duplicate WAN drop" }
    :if ([:len [/ip firewall filter find where comment="XGW-PANEL WAN drop staging"]] > 0) do={ :error "Inspect previous partial access update" }
    :local forward [/ip firewall filter find where chain=forward]
    :if ([:len $forward] = 0) do={ :error "Expected forward firewall rules" }
    /ip firewall filter add chain=forward action=drop in-interface-list=$wan out-interface=bridge-xgw dst-address=172.31.255.2 protocol=tcp dst-port=8443 comment="XGW-PANEL WAN drop staging" place-before=[:pick $forward 0]
    :local fresh [/ip firewall filter find where comment="XGW-PANEL WAN drop staging"]
    :if ([:len $fresh] != 1) do={ :error "WAN deny missing" }
    :if ([:len $drop] = 1) do={ /ip firewall filter remove $drop }
    /ip firewall filter set $fresh comment="XGW-PANEL WAN drop"
    # Keep the existing restricted rules until the WAN deny is installed.
    /ip firewall filter set $inbound in-interface="" in-interface-list=$notWan src-address-list=XGW-MGMT
    /ip firewall filter set $outbound out-interface="" out-interface-list=$notWan dst-address-list=XGW-MGMT
    /ip firewall nat set $nat in-interface="" in-interface-list=$notWan src-address-list=XGW-MGMT
    /ip firewall mangle set $pbr in-interface="" in-interface-list=$notWan src-address-list=XGW-MGMT
    # Compare canonical /32 entries even if RouterOS displays bare addresses.
    :local old [/ip firewall address-list find where list="XGW-MGMT"]
    :foreach n in=$wanted do={
      :local exists false
      :foreach id in=$old do={
        :local val [:tostr [/ip firewall address-list get $id address]]
        :if ([:typeof [:find $val "/"]] != "num") do={ :set val ($val . "/32") }
        :if ($val = $n) do={ :set exists true }
      }
      :if (!$exists) do={ /ip firewall address-list add list=XGW-MGMT address=$n comment="XGW-PANEL admin" }
    }
    :foreach id in=$old do={
      :local val [:tostr [/ip firewall address-list get $id address]]
      :if ([:typeof [:find $val "/"]] != "num") do={ :set val ($val . "/32") }
      :local keep false
      :foreach n in=$wanted do={ :if ($n = $val) do={ :set keep true } }
      :if (!$keep) do={ /ip firewall address-list remove $id }
    }
    /container envs set $env value="__NETWORKS__"
    :put "XGW-ACCESS-OK; start container, verify access and Xray before enabling gate"
  } do={ :put ("XGW-ACCESS-ERROR|" . $accessError) }
}
""".replace("__NETWORKS__",",".join(networks))

'''
replace("web-panel.py", 'def management_settings(env):\n', helper+'def management_settings(env):\n')

# A single panel entry point works on mobile as well as desktop.
replace("web/index.html", '<form id="login-form" class="login-card">',
        '<form id="login-form" class="login-card" method="post">')
replace("web/index.html", '<label>Пароль администратора<input id="password" type="password" required autocomplete="current-password"></label>',
'''<label>Пользователь<input name="username" value="admin" autocomplete="username" readonly></label>
    <label>Пароль администратора<input id="password" name="password" type="password" required autocomplete="current-password"></label>''')
replace("web/index.html", '<p id="login-error" role="alert" class="error"></p>',
'''<p id="login-error" role="alert" class="error"></p>
    <details><summary>Забыли пароль?</summary>
      <p class="subtle">В Terminal MikroTik:</p>
      <p><code>/container shell [find where name="xgw-pilot"]</code></p>
      <p class="subtle">В shell контейнера:</p>
      <p><code>xgw-web password</code></p>
      <p class="subtle">Введите новый пароль (не менее 8 символов) дважды. Предыдущие сеансы будут отозваны.</p>
    </details>''')
replace("web/index.html", '<button id="reload" class="secondary">Обновить</button>',
        '<button id="access" class="secondary" type="button">Управление доступом</button><button id="reload" class="secondary">Обновить</button>')

ui = r'''function passwordDialog(){
  const d=el('dialog',{},el('div',{class:'dialog-head'},el('h2',{},'Смена пароля')));
  const current=valueInput('current-password','',{type:'password',name:'current-password',autocomplete:'current-password',required:''});
  const next=valueInput('new-password','',{type:'password',name:'new-password',autocomplete:'new-password',minlength:8,maxlength:256,required:''});
  const repeat=valueInput('repeat-password','',{type:'password',name:'repeat-password',autocomplete:'new-password',minlength:8,maxlength:256,required:''});
  const status=el('p',{class:'subtle',role:'status'}),save=el('button',{class:'primary',type:'submit'},'Сохранить пароль');
  const close=btn('Закрыть',()=>d.close());
  const form=el('form',{method:'post',class:'form-grid'},el('input',{type:'text',name:'username',autocomplete:'username',value:'admin',hidden:''}),field('Текущий пароль',current),field('Новый пароль (от 8 символов)',next),field('Повторите новый пароль',repeat),el('div',{class:'actions right wide'},close,save));
  let pending=false;
  form.addEventListener('submit',async e=>{
    e.preventDefault();if(pending)return;
    if(next.value.length<8||next.value.length>256||next.value!==repeat.value){status.textContent='Пароли должны совпадать и содержать от 8 до 256 символов.';return;}
    pending=true;save.disabled=close.disabled=true;
    try{
      const r=await api('/api/password',{current:current.value,new:next.value});
      csrf=r.csrf;current.value=next.value=repeat.value='';
      status.textContent='Пароль изменён. Остальные сеансы завершены.';
    }catch(error){status.textContent=error.message}
    finally{pending=false;save.disabled=close.disabled=false;}
  });
  d.addEventListener('cancel',e=>{if(pending)e.preventDefault()});
  d.addEventListener('close',()=>{current.value=next.value=repeat.value='';d.remove()},{once:true});
  d.append(form,status);document.body.append(d);d.showModal();
}
async function accessDialog(){
  try{
    const a=await api('/api/access');
    const d=el('dialog',{},el('div',{class:'dialog-head'},el('h2',{},'Управление доступом')));
    const nets=textArea('management-networks',a.networks.join('\n'),5);
    const command=textArea('management-command','',12);command.readOnly=true;
    const status=el('p',{class:'subtle',role:'status'});
    const copy=btn('Копировать команду',async()=>{try{await navigator.clipboard.writeText(command.value)}catch{command.focus();command.select()}},'secondary',true);
    nets.addEventListener('input',()=>{command.value='';copy.disabled=true});
    const prepare=btn('Подготовить команду MikroTik',async()=>{prepare.disabled=true;command.value='';copy.disabled=true;try{
      const r=await api('/api/access/plan',{networks:cleanLines(nets.value)});
      command.value=r.command;copy.disabled=false;status.textContent='Команда подготовлена; настройки ещё не изменены.';
    }catch(e){status.textContent=e.message}finally{prepare.disabled=false}},'primary');
    d.append(btn('Сменить пароль',passwordDialog),el('p',{class:'subtle'},'Текущий IP: '+a.client),
      field('Разрешённые приватные IPv4 CIDR (один на строку)',nets),
      el('p',{class:'subtle'},'Доступ по IP источника с внутренних сетей, включая WireGuard. WAN запрещён.'),
      prepare,field('Команда Terminal MikroTik',command),copy,
      el('p',{class:'subtle'},'Сначала штатно отключите перенаправление XGW и остановите контейнер. Выполните команду в Terminal, затем запустите контейнер. Проверьте доступ и Xray, только затем включите перенаправление.'),
      status,el('div',{class:'actions right'},btn('Закрыть',()=>d.close())));
    d.addEventListener('close',()=>d.remove(),{once:true});document.body.append(d);d.showModal();
  }catch(e){message(e.message,'error')}
}
'''
replace("web/app.js", 'function routerReport(){\n', ui+'function routerReport(){\n')
replace("web/app.js", "$('logout').addEventListener('click',", "$('access').addEventListener('click',accessDialog);\n$('logout').addEventListener('click',")
replace("web/app.js", "      el('div',{class:'actions right'},btn('Готово',()=>{d.close();tab='overview';render()},'primary')));",
'''      el('div',{class:'notice'},el('h3',{},'Следующие шаги'),
        el('p',{},'В разделе «Маршрутизация» настройте правила, выход по умолчанию и при необходимости профили устройств. Примените правила Xray.'),
        el('p',{},'В разделе «Серверы и подписки» проверьте список узлов. При необходимости исключите лишние и нерабочие узлы через «Фильтры и выбор», затем примените пул узлов.'),
        el('p',{},'После применения изменений повторно проверьте доступ к нужным ресурсам.')),
      el('div',{class:'actions right'},
        btn('Готово',()=>{d.close();tab='overview';render()}),
        btn('Проверить подписки',()=>{d.close();tab='servers';render()}),
        btn('Настроить маршрутизацию',()=>{d.close();tab='routing';render()},'primary')));''')

# Test old and new sessions, validation and refusal without CSRF via existing TLS fixture.
replace("tests/test_web_panel.py", '    def test_login_rate_limit(self):',
'''    def test_change_password_and_access_plan(self):
        w.atomic(self.state/'auth.json',w.password_record('test-only-credential'))
        a=w.Auth(self.state)
        sid,_=a.login('127.0.0.1','test-only-credential')
        second,_=a.login('127.0.0.2','test-only-credential')
        for current,new in [('bad','new-pass'),('test-only-credential','short')]:
            with self.assertRaises(w.Fault): a.change_password(sid,'127.0.0.1',current,new)
        new_sid,item=a.change_password(sid,'127.0.0.1','test-only-credential','new-pass')
        self.assertEqual(a.session(new_sid)['csrf'],item['csrf'])
        for old in (sid,second):
            with self.assertRaises(w.Fault): a.session(old)
        self.assertTrue(w.password_ok(a.record(),'new-pass'))
        with self.assertRaises(w.Fault): a.login('127.0.0.1','test-only-credential')
        a.login('127.0.0.1','new-pass')
        nets=w.management_plan_networks(['192.168.1.0/24','10.100.0.0/24'],'192.168.1.26')
        self.assertEqual(nets,['192.168.1.0/24','10.100.0.0/24'])
        r=w.management_access_rsc(nets)
        self.assertLess(r.index('XGW-PANEL WAN drop'),r.index('/ip firewall filter set $inbound'))
        self.assertIn('in-interface-list=$notWan',r)
        self.assertIn('/container envs set $env value="192.168.1.0/24,10.100.0.0/24"',r)
        for bad in (['0.0.0.0/0'],['192.168.1.2/24'],['10.100.0.0/24'],['192.168.1.0/24','8.8.8.0/24']):
            with self.assertRaises(w.Fault): w.management_plan_networks(bad,'192.168.1.26')
    def test_login_rate_limit(self):''')
replace("tests/test_web_panel.py", "        self.assertEqual(req('POST','/api/logout',{},h)[0],200)",
'''        change={'current':'test-only-credential','new':'new-pass'}
        self.assertEqual(req('POST','/api/password',change,hs)[0],401)
        self.assertEqual(req('POST','/api/password',change,{**hs,'Cookie':cookie})[0],403)
        self.assertEqual(req('GET','/api/access',headers={'Cookie':cookie})[0],200)
        code,raw,headers=req('POST','/api/password',change,h)
        self.assertEqual(code,200,raw)
        self.assertEqual(req('GET','/api/state',headers={'Cookie':cookie})[0],401)
        cookie=headers['Set-Cookie'].split(';')[0]
        h={**hs,'Cookie':cookie,'X-CSRF-Token':json.loads(raw)['csrf']}
        self.assertEqual(req('POST','/api/logout',{},h)[0],200)''')
replace("tests/test_wizard_ui.js", "  assert(modal.textContent.includes('Настройка завершена'));",
'''  assert(modal.textContent.includes('Настройка завершена'));
  assert(modal.textContent.includes('Следующие шаги'));
  assert(modal.textContent.includes('Фильтры и выбор'));
  assert(find(e=>e.tag==='button'&&e.textContent==='Проверить подписки'));
  await click('Настроить маршрутизацию');
  assert.equal(c.tab,'routing');
  assert.equal(modal.open,false);''')

# Static regression guard: no LAN-interface restriction on panel access.
replace("tests/test_install_scripts.py", '    def test_update_downloads_before_stopping_and_never_enables_gate(self):',
"""    def test_management_wan_block_and_source_acl(self):
        src=(ROOT/'install.rsc').read_text()
        self.assertIn('action=drop in-interface-list=$xgwWAN out-interface=bridge-xgw dst-address=172.31.255.2 protocol=tcp dst-port=8443 comment="XGW-PANEL WAN drop"',src)
        self.assertLess(src.index('XGW-PANEL WAN drop'),src.index('XGW-PILOT WAN allow'))
        for label in ('XGW-PANEL management inbound','XGW-PANEL management return','XGW-PANEL management PBR bypass','XGW-PANEL LAN HTTPS'):
            rule=next(line for line in src.splitlines() if 'comment="'+label+'"' in line and ' add chain=' in line)
            self.assertIn('interface-list=$xgwNotWAN',rule)
            self.assertIn('address-list=XGW-MGMT',rule)
            self.assertNotIn('interface=$xgwLAN',rule)

    def test_update_downloads_before_stopping_and_never_enables_gate(self):""")

# Refresh install instructions without changing the existing security checks.
doc=read("INSTALL.md")
begin=doc.index("## 1. Чистая установка")
end=doc.index("## 2. Обновление",begin)
section=doc[begin:end]
steps=r"""1. Скачайте установочный ZIP для ARM64 из [GitHub Releases](https://github.com/pterodaktil02/xgw/releases). Проверьте SHA256 образа.
2. Распакуйте архив на смонтированный ext4-накопитель. TAR, install.rsc и update.rsc должны находиться в одной папке.
3. Для типовой конфигурации редактировать install.rsc не требуется. Установщик находит единственный подходящий TAR, статический приватный IPv4 интерфейса из списка LAN, его подсеть, список WAN и порт панели (9443–9453). При неоднозначности он остановится до изменения конфигурации. Для нестандартной конфигурации заполните нужные параметры в начале install.rsc. Все внешние интерфейсы должны быть включены в WAN.
4. В Terminal выполните импорт, указав фактическую точку монтирования и папку. Например:

   ```routeros
   /import file-name=usb1-fs/xgw-0.8.2-arm64-install/install.rsc verbose=yes dry-run
   /import file-name=usb1-fs/xgw-0.8.2-arm64-install/install.rsc
   ```

"""
section,n=re.subn(r"(?ms)^1\. .*?(?=^5\. )",lambda _:steps,section,count=1)
assert n==1, "INSTALL.md: numbered setup not found"
section=section.replace("Установка не заменяет существующий XGW.", """После завершения мастера откройте «Маршрутизация», задайте правила и выход по умолчанию. При необходимости в «Серверы и подписки» исключите лишние узлы через «Фильтры и выбор». Примените изменения и повторно проверьте сеть.

Установка не заменяет существующий XGW.""",1)
section += """### Управление доступом

По умолчанию разрешена обнаруженная приватная LAN-подсеть. Управление доступом в панели позволяет сменить пароль (8–256 символов без обязательных спецсимволов) и подготовить команду MikroTik для синхронизации разрешённых приватных CIDR в XGW-MGMT и XGW_WEB_ALLOW. Ни один WAN-интерфейс не допускается, независимо от IP источника. Из разрешённых маршрутизируемых внутренних сетей, в том числе WireGuard, используйте HTTPS-адрес панели, сообщённый установщиком.

Для изменения CIDR сгенерируйте команду, сначала штатно выключите gate и остановите контейнер, выполните её в Terminal и запустите контейнер. Команда также переводит стандартные правила предыдущего выпуска с привязки к LAN на общий список разрешённых источников без WAN. После запуска проверьте доступ и работу Xray, только затем включите gate. Требуется фактическая проверка RouterOS; не удаляйте старый контейнер при обновлении.

Если пароль утерян, на экране входа откройте «Забыли пароль?». В локальном Terminal MikroTik выполните `/container shell [find where name="xgw-pilot"]`, затем в shell контейнера — `xgw-web password`. Новый пароль вводится дважды, старые сеансы аннулируются. У браузера может потребоваться доверие к сертификату панели для сохранения пароля.

"""
staged["INSTALL.md"]=doc[:begin]+section+doc[end:]
doc=read("README.md")
begin=doc.index("## Установка")
next_section=re.search(r"(?m)^## ",doc[begin+1:])
end=begin+1+next_section.start() if next_section else len(doc)
staged["README.md"]=doc[:begin]+"""## Установка

1. Скачайте установочный ZIP ARM64 из [GitHub Releases](https://github.com/pterodaktil02/xgw/releases).
2. Распакуйте архив на ext4-накопитель, оставив TAR и скрипты в одной папке.
3. Выполните импорт install.rsc. Для типовой конфигурации параметры определяются автоматически; установщик выдаёт адрес HTTPS-панели и начальный пароль.
4. Пройдите мастер, затем настройте маршрутизацию и при необходимости отфильтруйте подписки.

До ручного подтверждения перенаправление LAN выключено. Управление разрешено с доверенных приватных источников; WAN для панели закрыт. В «Управление доступом» можно сменить пароль и сформировать команду изменения разрешённых CIDR. Аварийный сброс описан на экране входа.

Подробности — в [INSTALL.md](INSTALL.md).

"""+doc[end:]
# Release labels only; never republish v0.8.1.
for name in ("INSTALL.md","README.md","build.sh","install.rsc","update.rsc",
             "subscriptions.py","test-image.sh","web/index.html","web-panel.py"):
    staged[name]=read(name).replace("0.8.1","0.8.2").replace("v081","v082")
# All replacements validated before any file is written. No git operations.

for name, data in staged.items():
    (root/name).write_text(data)
    print("Patched:",name)
