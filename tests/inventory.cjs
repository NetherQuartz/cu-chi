// Optional browser regression test. Run with Playwright available to Node and CHROME
// set to a Chromium executable, or install the Playwright browser. No real API calls.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const path=require('node:path');
const root=path.join(__dirname,'../internal/httpapp/web');
const now=new Date().toISOString();
const base={ssh_user:'root',ssh_port:22,ssh_auth_method:'saved_key',ssh_key_id:'key',hostname:'192.0.2.1',host_key_fingerprint:'example',edit_revision:2};
const servers=[
 {...base,id:'a',name:'Север',endpoint:'awg.example',is_default:true,vpn_state:'ready',country_code:'FI',city:'Хельсинки',vpn_port:51820,hardening_enabled:true,created_at:'2025-01-01T10:00:00Z'},
 {...base,id:'x',hostname:'192.0.2.2',name:'Запад',vpn_state:'checked',country_code:'NL',created_at:'2025-01-03T10:00:00Z'},
 {...base,id:'n',hostname:'192.0.2.3',name:'Новый',vpn_state:'new',country_code:'NL',created_at:'2025-01-02T10:00:00Z'},
 {id:'z',name:'Старый (удалён)',deleted_at:now,country_code:'DE',created_at:'2025-01-01T11:00:00Z'}
];
const xray={id:'x',name:'Запад',transport:'xhttp',domain:'site.example',applied:4,revision:4,published:true};
async function run(browser,width,role,colorScheme){
 const context=await browser.newContext({viewport:{width,height:900},colorScheme,serviceWorkers:'block'});
 const page=await context.newPage(),errors=[],mutations=[];
 let inventory=servers;
 let xrayAdmin={...xray,egress_mode:'direct',applied_egress_mode:'direct'};
 const notices=[
  {id:'warning',kind:'job_failed',severity:'warning',operation:'host_key_mismatch',actor_names:'Alice',server_id:'a',server_name:'Север',created_at:now},
  ...[['warp_offline','outbound_xray'],['warp_offline','outbound_xray_check'],['warp_recovered','outbound_xray_check'],
      ['outage','outbound_awg'],['recovery','outbound_awg'],['job_failed','outbound']].map(([kind,operation],i)=>
   ({id:'route'+i,kind,operation,server_id:'x',server_name:'Запад',created_at:now,severity:'warning'}))
 ];
 page.setDefaultTimeout(3800);
 page.on('pageerror',e=>{errors.push(e.message);console.error(e.message,e.stack);});
 const devices=[
  {id:'d',user_id:'me',name:'Телефон',platform:'android',owner:'Alice',
   awg_activity:{observed:true,online:true,last_seen:now},xray_activity:{observed:true,online:false,last_seen:'2025-01-03T10:00:00Z'}},
  {id:'m',user_id:'me',name:'Рабочий ноутбук',platform:'macos',owner:'Alice'}
 ];
 const tablet={id:'r',user_id:'other',name:'Планшет',platform:'ios',owner:'Bob'};
 if(role==='admin')devices.push({id:'g',user_id:'me',name:'Дом',platform:'gateway',owner:'Alice',managed_gateway:true},tablet);
 const profiles=[
  {id:'p',device_id:'d',desired:true,state:'ready',server_id:'a',server_name:'Север',revision:2},
  {id:'q',device_id:'d',desired:false,state:'revoking',server_id:'z',server_name:'Старый',revision:1},
  {id:'t',device_id:'m',desired:true,state:'pending',server_id:'a',server_name:'Север',revision:1}
 ];
 await page.route('**/*',async r=>{
  const q=r.request(),url=new URL(q.url()),p=url.pathname;
  if(url.hostname!=='127.0.0.1'){errors.push('external request');return r.abort();}
  if(!p.startsWith('/api/'))return r.fulfill({path:path.join(root,p==='/'?'index.html':p)});
  if(role!=='admin'&&p.startsWith('/api/admin/'))errors.push('admin route as user');
  if(q.method()!=='GET'&&p!=='/api/session/activity'){
   mutations.push([q.method(),p+url.search,q.headers()['x-csrf-token']]);
   if(p==='/api/devices/r'){devices.pop();return r.fulfill({status:202,json:{pending:true}});}
   if(p.endsWith('/egress'))return r.fulfill({status:202,json:{status:'queued'}});
   return r.fulfill({status:204});
  }
  if(url.searchParams.get('qr'))return r.fulfill({path:path.join(root,'icon-192.png')});
  const data={
   '/api/public':{dev_auth:false},'/api/me':{user:{id:'me',username:'Alice',role},csrf_token:'token'},
   '/api/devices':devices,'/api/profiles':profiles,'/api/admin/servers':inventory,'/api/admin/xray':[xrayAdmin],
   '/api/admin/ssh-keys':[{id:'key',name:'Тестовый ключ',server_count:3}],
   '/api/services':[servers[0]],'/api/health':[{server_id:'a',checked_at:now,result:'ok'}],
   '/api/xray':{devices:[{device_id:'d',revision:4,desired:true}],servers:[xray],archived_servers:{}},
   '/api/devices/d/xray/import':{subscription:'https://portal.example/sub',links:['example']},
   '/api/notifications':notices,
   '/api/push':{preferences:{}},'/api/notifications/unread-count':{count:1},'/api/vpn':{available:true,server_id:'a',server_name:'Север'},
   '/api/admin/gateways':[{id:'gw',name:'Дом',device_id:'g',hostname:'192.0.2.4',router_ip:'192.0.2.5',state:'checked'}],
   '/api/session/activity':{expires_at:'2050-01-01T00:00:00Z'}
  };
  return r.fulfill({json:data[p]??[]});
 });
 const sel=s=>page.locator(s);
 const assertLayout=async(view)=>{
  assert.equal(await sel('#page-error').isVisible(),false,await sel('#page-error').textContent());
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width,view+' page overflow');
  const bad=await sel('#'+view+' .device-card, #'+view+' .server-card').evaluateAll(cards=>cards.filter(c=>c.scrollWidth>c.clientWidth+1).map(c=>c.dataset.key));
  assert.deepEqual(bad,[],view+' card overflow');
  if(process.env.CUCHI_SCREENSHOTS)await page.screenshot({path:path.join(process.env.CUCHI_SCREENSHOTS,view+'-'+width+'.png')});
 };
 await page.goto('http://127.0.0.1:8124/');
 await sel('#devices .device-card').first().waitFor();
 await assertLayout('devices');
 assert.equal(await sel('[data-key="d"] .protocol').count(),2);
 const presence=sel('[data-key="d"] .device-activity');
 assert.equal(await presence.count(),2);
 assert.match(await presence.first().innerText(),/В сети/);
 assert.match(await presence.last().innerText(),/Был в сети/);
 assert.equal(await presence.last().locator('time').getAttribute('datetime'),'2025-01-03T10:00:00Z');
 devices[0].awg_activity={observed:false,online:false,last_seen:now};
 devices[0].xray_activity={observed:true,online:true,last_seen:now};
 await page.evaluate(()=>loadDevices());
 assert.equal(await sel('[data-key="d"] .device-activity.online').count(),1);
 assert.match(await presence.last().innerText(),/В сети/);
 assert.match(await presence.first().innerText(),/Был в сети/);
 assert.equal(await sel('[data-key="m"] .progress').count(),1);
 assert.equal(await sel('[data-key="r"]').count(),0);
 await sel('[data-key="d"]').getByText('Подписка и QR').click();
 await sel('#xray-import[open]').waitFor();
 assert.equal(await sel('#xray-url').inputValue(),'https://portal.example/sub');
 await sel('#xray-import [data-close]').click();
 await page.waitForFunction(()=>document.querySelector('#xray-url').value==='');
 await sel('[data-key="d"]').getByText('Перевыпустить').click();
 assert.match(await sel('#profile-title').textContent(),/AWG/);
 await page.keyboard.press('Escape');
 const owner=sel('#device-owner');
 if(role==='admin'){
  assert.equal(await sel('[data-key="g"] .delete-device').count(),0);
  assert.equal(await owner.inputValue(),'me');
  assert.equal(await sel('#nav-count').textContent(),'3');
  assert.equal(await owner.locator('option').count(),3);
  assert.match(await owner.locator('option[value="other"]').textContent(),/Bob/);
  await owner.selectOption('other');
  assert.equal(await sel('#devices > article').count(),1);
  assert.equal(await sel('[data-key="r"]').isVisible(),true);
  assert.equal(await sel('#nav-count').textContent(),'1');
  await sel('#device-search').fill('Телефон');
  assert.equal(await sel('#devices > article').count(),0);
  await sel('#device-search').fill('');
  await sel('[data-view="events"]').click();
  await sel('[data-view="devices"]').click();
  await page.evaluate(()=>loadDevices());
  assert.equal(await owner.inputValue(),'other');
  assert.equal(await sel('[data-key="r"]').isVisible(),true);
  await owner.selectOption('');
  await page.evaluate(()=>loadDevices());
  assert.match(await owner.locator('option:checked').textContent(),/Все пользователи/);
  assert.equal(await sel('#nav-count').textContent(),'4');
  await sel('#device-search').fill('Bob');
  assert.equal(await sel('#devices > article').count(),1);
  await sel('[data-key="r"] .delete-device').click();
  assert.match(await sel('#delete-description').textContent(),/Bob/);
  await sel('#delete-form [type=submit]').click();
  await sel('#delete-dialog').waitFor({state:'hidden'});
  assert.match(await sel('#toast').textContent(),/не подтверждён/);
  assert.deepEqual(mutations,[['DELETE','/api/devices/r?local=true','token']]);
  await sel('[data-view="servers"]').click();
  await sel('#servers .server-card').first().waitFor();
  await assertLayout('servers');
  assert.equal(await sel('#servers [data-key="a"] .server-created').getAttribute('datetime'),servers[0].created_at);
  assert.match(await sel('#servers [data-key="a"] .server-created').innerText(),/Добавлен .*2025.*\d\d:\d\d/);
  assert.equal(await sel('#servers .server-card').count(),3);
  assert.doesNotMatch(await sel('[data-key="a"]').textContent(),/Xray/);
  assert.doesNotMatch(await sel('[data-key="x"]').textContent(),/AWG|Amnezia/);
  const form=sel('#server-form'),country=form.locator('[name=country_code]'),method=form.locator('[name=ssh_auth_method]');
  const saveServer=async(verb,path)=>{
   const saved=page.waitForRequest(r=>r.method()===verb&&new URL(r.url()).pathname===path);
   await form.locator('[type=submit]').click();
   const data=(await saved).postDataJSON();
   await form.waitFor({state:'hidden'});
   return data;
  };
  await sel('#add').click();
  await form.waitFor();
  assert.equal(await country.inputValue(),'');
  assert.deepEqual(await country.locator('optgroup[label="Недавние"] option').evaluateAll(opts=>opts.map(o=>o.value)),['NL','DE','FI']);
  const codes=await country.evaluate(s=>Array.from(s.options,o=>o.value));
  assert.equal(new Set(codes).size,codes.length);
  assert.ok(codes.includes('JP'));
  await form.locator('[name=name]').fill('Тест');
  await form.locator('[name=hostname]').fill('192.0.2.4');
  await country.selectOption('NL');
  await form.locator('[name=host_key_policy]').selectOption('manual');
  assert.equal(await form.locator('[name=host_key_fingerprint]').isVisible(),true);
  await form.locator('[name=host_key_policy]').selectOption('tofu');
  assert.deepEqual(await saveServer('POST','/api/admin/servers'),{
   name:'Тест',hostname:'192.0.2.4',ssh_port:22,ssh_user:'root',country_code:'NL',city:'',
   host_key_policy:'tofu',ssh_auth_method:'saved_key',ssh_key_id:'key'
  });
  const x=sel('[data-key="x"]');
  await x.locator('.server-settings > summary').click();
  await page.evaluate(()=>loadServers());
  assert.equal(await x.getByText('Скрыть из подписок').isVisible(),true);
  const exit=x.getByRole('group',{name:'Выход в интернет · Xray'});
  const warp=exit.getByRole('button',{name:'Выход через WARP'});
  const direct=exit.getByRole('button',{name:'Прямой выход'});
  const dialog=sel('#egress-dialog'),terms=dialog.locator('[name=accept_terms]');
  const submit=dialog.locator('[type=submit]');
  const sendEgress=async(path,mode,outbound_id)=>{
   const next=page.waitForRequest(r=>r.method()==='POST'&&new URL(r.url()).pathname===path);
   await submit.click();
   assert.deepEqual((await next).postDataJSON(),{mode,accept_terms:mode==='warp',...outbound_id&&{outbound_id}});
   await dialog.waitFor({state:'hidden'});
   assert.deepEqual(mutations.at(-1),['POST',path,'token']);
  };
  const updateXray=async change=>{
   xrayAdmin={...xrayAdmin,...change};
   await page.evaluate(()=>loadServers());
  };
  assert.equal(await direct.isDisabled(),true);
  await warp.click();
  assert.match(await dialog.innerText(),/WARP для Xray/);
  assert.match(await dialog.innerText(),/«Запад»/);
  assert.equal(await dialog.evaluate(el=>el.scrollWidth<=el.clientWidth+1),true);
  if(process.env.CUCHI_SCREENSHOTS)await dialog.screenshot({path:path.join(process.env.CUCHI_SCREENSHOTS,'xray-egress-'+width+'.png')});
  const before=mutations.length;
  await submit.click();
  assert.equal(await terms.evaluate(el=>el.validity.valueMissing),true);
  assert.equal(mutations.length,before);
  await terms.check();
  const xrayPath='/api/admin/servers/x/xray/egress';
  await sendEgress(xrayPath,'warp');
  await updateXray({revision:5,egress_mode:'warp'});
  assert.match(await x.locator('.xray-egress').innerText(),/прямой выход · запрошен WARP/);
  assert.match(await exit.innerText(),/Запрошен WARP · применяется/);
  assert.equal(await warp.isDisabled(),true);
  assert.equal(await direct.isEnabled(),true);
  await updateXray({error:'warp_egress_failed',egress_error:'warp_egress_failed'});
  assert.equal(await x.getByText(/Проверка выхода через WARP не прошла/).count(),1);
  assert.doesNotMatch(await x.innerText(),/Повтор через|warp_egress_failed/);
  assert.match(await exit.innerText(),/Запрошен WARP · не подтверждён/);
  assert.equal(await warp.isEnabled(),true);
  // A rollback can clear the runtime error but retain a registration error.
  await updateXray({error:'',revision:6,applied:6,egress_mode:'direct',egress_error:'warp_registration_failed'});
  assert.match(await x.innerText(),/Не удалось зарегистрировать WARP/);
  assert.match(await x.innerText(),/выберите «Выход через WARP»/);
  assert.equal(await x.locator('.xray-egress').innerText(),'прямой выход');
  await assertLayout('servers');
  await warp.click();
  assert.equal(await terms.isChecked(),false);
  await terms.check();
  await sendEgress(xrayPath,'warp');
  await updateXray({applied:7,revision:7,egress_mode:'warp',applied_egress_mode:'warp',egress_error:''});
  assert.equal(await x.locator('.xray-egress').innerText(),'WARP');
  assert.equal(await warp.isDisabled(),true);
  assert.equal(await x.locator('.form-error').count(),0);
  await direct.click();
  assert.equal(await terms.isVisible(),false);
  assert.equal(await terms.isDisabled(),true);
  await sendEgress(xrayPath,'direct');
  // A mixed legacy VPS must not use its WARP registration twice.
  inventory=servers.map(s=>s.id==='x'?{...s,vpn_state:'ready',endpoint:'mixed.example',vpn_port:51820}:s);
  await updateXray({revision:8,egress_mode:'direct'});
  const mixedAWG=x.getByRole('group',{name:'Выход в интернет · AmneziaWG'});
  assert.equal(await mixedAWG.getByText('Выход через WARP').isDisabled(),true);
  inventory=inventory.map(s=>s.id==='x'?{...s,egress_mode:'warp'}:s);
  await updateXray({applied:8,applied_egress_mode:'direct'});
  assert.equal(await warp.isDisabled(),true);
  assert.match(await exit.innerText(),/сначала переключите AmneziaWG/);
  inventory=servers;
  await updateXray({applied:0});
  assert.equal(await x.locator('.xray-egress').count(),0);
  assert.equal(await exit.count(),0);
  await updateXray({applied:7,transport:'reality'});
  assert.doesNotMatch(await x.textContent(),/WARP/);
  await updateXray({...xray,egress_mode:'direct',applied_egress_mode:'direct'});
  const awg=sel('#servers [data-key="a"]');
  await awg.locator('.server-settings > summary').click();
  await awg.getByRole('group',{name:'Выход в интернет · AmneziaWG'}).getByText('Выход через WARP').click();
  assert.match(await dialog.innerText(),/WARP для AmneziaWG/);
  assert.equal(await terms.isChecked(),false);
  await terms.check();
  await sendEgress('/api/admin/servers/a/egress','warp');
  await awg.locator('.server-settings > summary').click();
  await x.getByText('Редактировать').click();
  await form.waitFor();
  assert.equal(await form.locator('[name=host_key_policy]').isVisible(),false);
  assert.match(await form.locator('#server-site-help').innerText(),/site\.example/);
  assert.equal(await country.inputValue(),'NL');
  await country.selectOption('JP');
  await method.selectOption('key');
  assert.equal(await form.locator('[name=private_key]').isVisible(),true);
  await method.selectOption('password');
  await form.locator('[name=password]').fill('test-only');
  assert.deepEqual(await saveServer('PUT','/api/admin/servers/x'),{
   name:'Запад',hostname:'192.0.2.2',ssh_port:22,ssh_user:'root',country_code:'JP',city:'',
   ssh_auth_method:'password',password:'test-only',edit_revision:2
  });
  inventory=[];
  await page.evaluate(()=>loadServers());
  await sel('#empty-add-server').click();
  await form.waitFor();
  assert.equal(await form.locator('[name=host_key_policy]').isVisible(),true);
  assert.equal(await form.locator('#server-site-help').isVisible(),false);
  assert.equal(await country.locator('optgroup').count(),0);
  assert.equal(await country.inputValue(),'');
  assert.equal(await method.inputValue(),'saved_key');
  await page.keyboard.press('Escape');
  inventory=servers;
  await page.evaluate(()=>loadServers());
  await sel('[data-filter="new"]').click();
  const first=sel('[data-key="n"]');
  await first.getByText('Развернуть Xray').click();
  await sel('#xray-transport select').selectOption('xhttp');
  assert.equal(await sel('#xray-site-options').isVisible(),true);
  await page.keyboard.press('Escape');
  await first.getByText('Развернуть AWG').click();
  assert.equal(await sel('#deploy-form input[name=endpoint]').inputValue(),'192.0.2.3');
  await page.keyboard.press('Escape');
  await sel('[data-filter="archive"]').click();
  assert.equal(await sel('#servers [data-key="z"]').count(),1);
  assert.match(await sel('#servers [data-key="z"]').innerText(),/Добавлен .*2025[\s\S]*Удалён /);

  // Dedicated exits use the ordinary SSH form, but never offer an ingress.
  await sel('[data-filter="live"]').click();
  await sel('#add').click();
  const kind=sel('#server-kind'),host=form.locator('[name=hostname]');
  assert.equal(await kind.inputValue(),'vpn');
  await kind.selectOption('outbound');
  assert.equal(await sel('#server-outbound-help').isVisible(),true);
  assert.equal(await form.evaluate(el=>el.scrollWidth<=el.clientWidth+1),true);
  await form.locator('[name=name]').fill('Выход 1');
  await host.fill('host.example');
  await form.locator('[type=submit]').click();
  await form.getByText(/укажите публичный IPv4/).waitFor();
  const outbound={...base,id:'out1',hostname:'192.0.2.7',name:'Выход 1',vpn_state:'new',outbound:{state:'new',port:51820,links:0}};
  inventory=[...servers,outbound];
  await host.fill(outbound.hostname);
  assert.deepEqual(await saveServer('POST','/api/admin/servers'),{
   name:outbound.name,hostname:outbound.hostname,ssh_port:22,ssh_user:'root',country_code:'',city:'',
   host_key_policy:'tofu',ssh_auth_method:'saved_key',ssh_key_id:'key',outbound:true
  });
  const exitCard=sel('#servers [data-key="out1"]');
  await exitCard.waitFor();
  assert.equal(await sel('#servers article').count(),1);
  assert.doesNotMatch(await exitCard.textContent(),/AWG|Xray|Защита VPS/);
  const deployExit=exitCard.getByText('Развернуть выходной сервер');
  assert.equal(await deployExit.isDisabled(),true);
  outbound.vpn_state='checked';
  await exitCard.getByText('Проверить SSH').click();
  await page.waitForFunction(()=>document.querySelector('[data-key="out1"] .primary:enabled'));
  assert.deepEqual(mutations.at(-1),['POST','/api/admin/servers/out1/check','token']);
  page.once('dialog',d=>d.accept());
  outbound.outbound.state='running';
  await deployExit.click();
  await exitCard.locator('.status-tag.progress').waitFor();
  assert.deepEqual(mutations.at(-1),['POST','/api/admin/servers/out1/outbound','token']);
  assert.equal(await deployExit.isDisabled(),true);
  Object.assign(outbound.outbound,{state:'ready',links:1,applied_at:now});
  await updateXray({egress_mode:'outbound',outbound_id:'out1'});
  await exitCard.locator('.server-settings > summary').click();
  assert.equal(await exitCard.getByText('Удалить сервер').isDisabled(),true);
  assert.match(await exitCard.innerText(),/Xray · Запад/);
  assert.equal(await exitCard.getByText('Обслуживание на час').isVisible(),true);
  await exitCard.getByText('Настроить защиту').click();
  const protection=sel('#hardening-form');
  await protection.locator('[name=ssh_port]').fill('12022');
  await protection.locator('[name=restrict_ssh]').check();
  assert.deepEqual(await sel('#hardening-ports li').allTextContents(),['SSH · TCP/12022 · только с IP NAS','WireGuard · UDP/51820']);
  await protection.locator('[name=confirm]').check();
  const hardeningRequest=page.waitForRequest(r=>r.method()==='POST'&&new URL(r.url()).pathname==='/api/admin/servers/out1/hardening');
  await protection.locator('[type=submit]').click();
  assert.deepEqual((await hardeningRequest).postDataJSON(),{edit_revision:2,enabled:true,confirm:true,ssh_port:12022,restrict_ssh:true,awg_port:51820,xray:false});
  await protection.waitFor({state:'hidden'});
  await exitCard.getByText('Редактировать').click();
  assert.equal(await kind.isVisible(),false);
  assert.equal(await host.isEditable(),false);
  await page.keyboard.press('Escape');
  await updateXray({egress_mode:'direct',outbound_id:''});

  // Exits outside the active tab must remain selectable and changes must
  // refresh the source card, including a change between two named exits.
  await sel('[data-filter="xray"]').click();
  await x.locator('.server-settings > summary').click();
  const chooseExit=exit.getByRole('button',{name:'Через свой сервер'});
  const picker=dialog.locator('[name=outbound_id]');
  await chooseExit.click();
  assert.equal(await picker.inputValue(),'out1');
  assert.equal(await terms.isDisabled(),true);
  await sendEgress(xrayPath,'outbound','out1');
  await updateXray({revision:9,applied:9,egress_mode:'outbound',applied_egress_mode:'outbound',outbound_id:'out1',applied_outbound_id:'out1',outbound_health:{result:'ok',checked_at:now}});
  assert.equal(await chooseExit.isDisabled(),true);
  assert.match(await x.innerText(),/Выход через свой сервер подтверждён/);
  const second={...outbound,id:'out2',hostname:'192.0.2.8',name:'Выход 2',outbound:{...outbound.outbound,links:0,state:'failed',error:'outbound_deploy_failed'}};
  inventory.push(second,{...outbound,id:'old',deleted_at:now});
  await page.evaluate(()=>loadServers());
  assert.equal(await chooseExit.isDisabled(),true);
  Object.assign(second.outbound,{state:'ready',error:''});
  await page.evaluate(()=>loadServers());
  await chooseExit.click();
  assert.equal(await picker.inputValue(),'out2');
  await sendEgress(xrayPath,'outbound','out2');
  await updateXray({revision:10,outbound_id:'out2'});
  assert.match(await x.locator('.xray-egress').innerText(),/Подтверждён .*Выход 1.*запрошен .*Выход 2/);
  await updateXray({error:'outbound_egress_failed',egress_error:'outbound_egress_failed'});
  assert.match(await x.innerText(),/Проверьте соединение между VPS/);
  assert.match(await exit.innerText(),/Выход 2.*не подтверждён/);
  await updateXray({applied:10,applied_outbound_id:'out2',error:'',egress_error:'',outbound_health:{result:'data',checked_at:now}});
  assert.match(await x.locator('.outbound-status.host-warning').innerText(),/не подтверждён/);
  await direct.click();
  assert.equal(await picker.isDisabled(),true);
  await sendEgress(xrayPath,'direct');
  await updateXray({transport:'reality'});
  assert.doesNotMatch(await x.textContent(),/WARP/);
  await chooseExit.click();
  await sendEgress(xrayPath,'outbound','out1');

  await sel('[data-filter="awg"]').click();
  await awg.locator('.server-settings > summary').click();
  await awg.getByText('Через свой сервер').click();
  assert.equal(await picker.inputValue(),'');
  assert.equal(await picker.locator('option').count(),3);
  await picker.selectOption('out1');
  assert.equal(await dialog.evaluate(el=>el.scrollWidth<=el.clientWidth+1),true);
  await sendEgress('/api/admin/servers/a/egress','outbound','out1');
  inventory=inventory.map(s=>s.id==='a'?{...s,egress_mode:'outbound',applied_egress_mode:'outbound',outbound_id:'out1',applied_outbound_id:'out1',outbound_health:{result:'ok',checked_at:'2025-01-01T10:00:00Z'}}:s);
  await page.evaluate(()=>loadServers());
  assert.match(await awg.innerText(),/выход через «Выход 1»/);
  assert.match(await awg.innerText(),/Нет свежей проверки выхода/);
  await assertLayout('servers');
  inventory=servers;
  xrayAdmin=xray;
  await sel('[data-view="gateways"]').click();
  await sel('#gateways .device-card').waitFor();
  await assertLayout('gateways');
  assert.equal(await sel('#gateways .protocol').count(),2);
  assert.equal(await sel('#gateways select').inputValue(),'x');
  await sel('[data-view="notifications"]').click();
  await sel('#notifications .notice-card').first().waitFor();
  const messages=await sel('#notifications').textContent();
  assert.match(messages,/отпечаток/);
  assert.match(messages,/Xray · Не удалось проверить выход/);
  assert.match(messages,/AmneziaWG · Выход через свой сервер не подтверждён/);
  assert.match(messages,/Не удалось настроить выходной сервер/);
  assert.equal(messages.match(/через свой сервер восстановлен/g)?.length,2);
  assert.doesNotMatch(messages,/WARP|Cloudflare/);
  await sel('#notifications').getByText('К серверу').first().click();
  await sel('[data-key="a"] .server-settings[open]').waitFor();
  profiles[2].server_id='z';
  profiles[2].needs_attention=true;
  await sel('[data-view="devices"]').click();
  await sel('#device-search').fill('');
  await sel('[data-key="m"]').getByText('Перевыпустить').waitFor();
  // Reload with no personal devices. The admin must still start in their own account.
  devices.splice(0,devices.length,tablet);
  await page.reload();
  await sel('#device-empty').waitFor();
  assert.equal(await owner.inputValue(),'me');
  assert.equal(await sel('#nav-count').textContent(),'0');
  await owner.selectOption('other');
  assert.equal(await sel('[data-key="r"]').isVisible(),true);
 }else{
  assert.equal(await sel('[data-view="servers"]').isVisible(),false);
  assert.equal(await owner.isVisible(),false);
  await sel('[data-view="notifications"]').click();
  await sel('#notifications .empty-state').waitFor();
  assert.equal(await sel('#notifications .notice-card').count(),0);
  assert.deepEqual(mutations,[]);
 }
 assert.deepEqual(errors,[]);
 console.log(width,colorScheme,role,'passed');
 await context.close();
}
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROME,headless:true});
 try{
  for(const settings of [[1360,'admin','light'],[390,'admin','dark'],[320,'admin','light'],[768,'user','dark']])await run(browser,...settings);
 }finally{await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
