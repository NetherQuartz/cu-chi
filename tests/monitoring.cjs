// Run like tests/inventory.cjs. All responses are synthetic and local.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const path=require('node:path');
const root=path.join(__dirname,'../internal/httpapp/web');

async function run(browser,width,role,colorScheme){
 const context=await browser.newContext({viewport:{width,height:900},colorScheme,serviceWorkers:'block'});
 const page=await context.newPage(),errors=[];
 if(role==='user')await page.addInitScript(()=>{
  const registration={pushManager:{getSubscription:async()=>({endpoint:'https://push.example/device'})}};
  Object.defineProperty(navigator,'serviceWorker',{value:{register:async()=>registration,ready:Promise.resolve(registration)}});
 });
 page.setDefaultTimeout(5000);
 page.on('pageerror',e=>{errors.push(e.message);console.error(e.message,e.stack);});
 const now=Date.now(),at=minutes=>new Date(now-minutes*60000).toISOString();
 const base={ssh_user:'root',ssh_port:22,ssh_auth_method:'saved_key',hostname:'192.0.2.1',host_key_fingerprint:'example'};
 const servers=[
  {...base,id:'a',name:'Север',endpoint:'awg.example',is_default:true,vpn_state:'ready',country_code:'FI',city:'Хельсинки',vpn_port:51820},
  {...base,id:'x',hostname:'192.0.2.2',name:'Запад',vpn_state:'checked'}
 ];
 const xray={id:'x',name:'Запад',transport:'xhttp',domain:'site.example',applied:4,revision:4,published:true};
 const awgHealth={server_id:'a',checked_at:at(4),result:'ok'},xrayHealth={server_id:'x'};
 const rows=Array.from({length:12},(_,i)=>({
  device_id:'phone',device_name:'Телефон',user_id:'me',username:'Alice',server_id:'s'+i,server_name:'Сервер '+i+' '+('ОченьДлинноеИмя'.repeat(4))+' (удалён)',
  upload:12345,download:54321,upload_rate:3943,download_rate:8543,lifetime_upload:8595365,lifetime_download:957424,handshake:at(15),last_at:at(1)
 }));
 const points=Array.from({length:60},(_,i)=>({
  at:at(60-i),upload:i*24567,download:1258866+65510*Math.sin(i),samples:4,gaps:i===11?1:0,
  cores:4,memory_used:2**31,memory_total:2**32,disk_total:2**35,disk_used:2**34,
  interface:'eth0',rx:2**33,tx:2**30,receive_rate:i*32547,send_rate:120153+5691*Math.cos(i),cpu_percent:16+9*Math.sin(i/2),
  tunnel:true,xray:true,site:true,xray_rss:134217728,caddy_rss:33554432
 }));
 const history=points.filter((_,i)=>i<20||i>29).map((p,i)=>i>=31&&i<38?{at:p.at,missing:true,issue:'collection_failed'}:p);
 const success={dns:'ok',site:'ok',control:'skipped',ssh:'',diagnosis:'ok'};
 const sshOnly={...success,ssh:'ssh_connect_failed',control:'ok',diagnosis:'ssh_only'};
 const down={...sshOnly,site:'tcp',diagnosis:'unreachable'};
 const xHistory=history.map((p,i)=>p.missing?
  {...p,issue:'ssh_connect_failed',reachability:i<34?sshOnly:down}:{...p,reachability:success});
 const incidents=['net_ssh_only','net_dns','net_network','net_unreachable','net_site','net_server','net_unknown',''];
 const notices=incidents.map(operation=>({kind:'host_offline',operation,severity:'warning',server_id:'x',server_name:xray.name,created_at:at(1)}));
 notices.push({...notices[0],kind:'host_recovered',operation:'',severity:'info'});
 const warpStart=notices.length;
 const warpNotices=[
  ['warp_offline','warp_xhttp',/Xray · Выход через WARP не подтверждён/],
  ['warp_offline','warp_xhttp_off',/Xray · Запрос прошёл без WARP/],
  ['warp_offline','warp_xhttp_check',/Xray · Не удалось проверить WARP/],
  ['warp_offline','warp_xhttp_partial',/Xray · Через WARP доступны не все сайты/],
  ['warp_offline','warp_xhttp_failed',/Xray · Попытка восстановления WARP не удалась/],
  ['warp_reconnect_failed','warp_xhttp',/Xray · Попытка восстановления WARP не удалась/],
  ['warp_reconnect_failed','warp_awg',/AmneziaWG · Попытка восстановления WARP не удалась/],
  ['outage','warp_awg_failed',/AmneziaWG · Попытка восстановления WARP не удалась/],
  ['warp_recovered','warp_xhttp',/Xray · Выход через WARP подтверждён/],
  ['outage','warp_awg',/AmneziaWG · Проверка VPN с WARP не прошла/],
  ['recovery','warp_awg',/AmneziaWG · Выход через WARP подтверждён/]
 ];
 for(const [kind,operation] of warpNotices){
  const server=operation.startsWith('warp_awg')?servers[0]:xray;
  notices.push({...notices[0],kind,operation,server_id:server.id,server_name:server.name});
 }
 for(const kind of ['outage','recovery'])notices.push({...notices[0],kind,operation:''});
 const familyNotices=['reminder','awg_profile_update','xray_available','test'].map(kind=>({kind,severity:'info',created_at:at(2)}));
 const legacyNotices=['outage','recovery','host_offline','host_recovered','warp_offline','warp_recovered','warp_reconnect_failed','management','job_failed'].map(kind=>({...notices[0],kind}));
 let preferences={outages:true,recovery:true,reminders:true,operations:true,obsolete:true};
 let userNotices=[...legacyNotices,...familyNotices],testCount=0;
 let latestCheck={reachability:success};
 let exitCheck={};
 let stamp=at(1);
 const memory={
  total_kib:2097152,available_kib:1572864,swap_total_kib:0,swap_free_kib:0,
  containers:{xray:{current:33554432,peak:67108864,limit:0,oom_kill:0},caddy:{current:20510123,peak:0,limit:268435456,oom_kill:1}},
  previous:{available:true,kernel_oom:1,oomd_kill:0,io_errors:0,hung_tasks:0},
  kills:[{at:at(15),source:'kernel',process:'xray',rss_kib:786432,tasks:{xray_kib:786432,caddy_kib:68608,other_kib:262144,victim_anon_kib:737280}}]
 };
 let memoryChecks=0;
 const reconnects=[];
 await page.route('**/*',async r=>{
  const url=new URL(r.request().url()),p=url.pathname;
  if(url.hostname!=='127.0.0.1'){errors.push('external request');return r.abort();}
  if(!p.startsWith('/api/'))return r.fulfill({path:path.join(root,p==='/'?'index.html':p)});
  if(role!=='admin'&&p.startsWith('/api/admin/'))errors.push('admin route as user');
  if(p==='/api/push/preferences'){
   if(r.request().method()!=='PUT'||r.request().headers()['x-csrf-token']!=='token')errors.push('bad preferences request');
   preferences=r.request().postDataJSON();
   return r.fulfill({status:204});
  }
  if(p==='/api/push/status')return r.fulfill({json:{registered:true,status:testCount?'pending':''}});
  if(p==='/api/push/test'){
   if(r.request().method()!=='POST'||r.request().postDataJSON().endpoint!=='https://push.example/device')errors.push('bad test push');
   testCount++;
   return r.fulfill({status:204});
  }
  if(p.endsWith('/warp/reconnect')){
   const request=r.request();
   reconnects.push([p,request.method(),request.headers()['x-csrf-token'],request.postDataJSON()]);
   if(reconnects.length===1)return r.fulfill({status:429,json:{error:'Дождитесь следующей попытки'}});
   if(reconnects.length===2)return r.fulfill({status:409,json:{error:'Сервер занят'}});
   const check=p.includes('/x/')?xrayHealth.warp:awgHealth.warp;
   check.reconnect_state='queued';
   return r.fulfill({status:202,json:{status:'queued'}});
  }
  if(p==='/api/admin/servers/x/memory-check'){
   memoryChecks++;
   if(r.request().method()!=='POST'||r.request().headers()['x-csrf-token']!=='token'||r.request().postData()!=='{}')errors.push('bad memory request');
   if(memoryChecks===3)return r.fulfill({status:504,json:{error:'Сервер не успел завершить проверку памяти'}});
   return r.fulfill({json:memory});
  }
  if(p==='/api/traffic'){
   const server=url.searchParams.get('server_id');
   const data={since:at(60),until:at(0),bucket_seconds:60,history:points,rows:rows.filter(row=>!server||row.server_id===server)};
   if(server&&role==='admin')data.checks=[{at:at(45),issue:'collection_failed'},{at:at(43)},{at:at(1)}];
   return r.fulfill({json:data});
  }
  const data={
   '/api/public':{dev_auth:false},'/api/me':{user:{id:'me',username:'Alice',role},csrf_token:'token'},
   '/api/admin/servers':servers,'/api/admin/xray':[xray],
   '/api/admin/monitoring':servers.map(server=>({server_id:server.id,latest:points.at(-1),succeeded_at:stamp,attempted_at:stamp,...(server.id==='x'?latestCheck:server.outbound?exitCheck:{})})),
   '/api/health':[awgHealth,xrayHealth],
   '/api/admin/servers/x/history':xHistory,'/api/admin/servers/a/history':history,
   '/api/notifications':role==='admin'?notices:userNotices,'/api/push':{preferences},
   '/api/notifications/unread-count':{count:0},
   '/api/session/activity':{expires_at:'2050-01-01T00:00:00Z'}
  };
  return r.fulfill({json:data[p]??[]});
 });
 const sel=s=>page.locator(s);
 const assertLayout=async(view)=>{
  assert.equal(await sel('#page-error').isVisible(),false,await sel('#page-error').textContent());
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width,view+' page overflow');
  const bad=await sel('#'+view+'-view .metric-panel, #'+view+'-view #traffic-table').evaluateAll(cards=>cards.filter(c=>c.scrollWidth>c.clientWidth+1).map(c=>c.className));
  assert.deepEqual(bad,[],view+' card overflow');
  if(process.env.CUCHI_SCREENSHOTS)await page.screenshot({path:path.join(process.env.CUCHI_SCREENSHOTS,'monitor-'+view+'-'+width+'.png'),fullPage:true});
 };
 await page.goto('http://127.0.0.1:8124/?view=traffic');
 await sel('#traffic-table .traffic-servers summary').waitFor();
 assert.equal(await sel('.traffic-servers summary').textContent(),'12 серверов');
 await sel('#traffic-chart .legend-partial summary').click();
 assert.match(await sel('#traffic-chart .legend-partial p').innerText(),/сброса счётчиков/);
 await sel('#traffic-chart .legend-partial summary').click();
 await assertLayout('traffic');
 await sel('.traffic-servers summary').click();
 await sel('.traffic-servers button').first().click();
 await sel('.traffic-servers > .traffic-server-list').waitFor();
 assert.equal(await sel('#traffic-chart .plot-failed').count(),role==='admin'?1:0);
 await sel('#traffic-reset').click();
 await sel('.traffic-servers summary').waitFor();
 await sel('#traffic-group').selectOption('pairs');
 await page.waitForFunction(()=>document.querySelectorAll('#traffic-table tbody tr').length===12);
 await assertLayout('traffic');
 await sel('#traffic-group').selectOption('users');
 await sel('.traffic-servers summary').waitFor();
 await sel('#traffic-table tr button').first().click();
 await page.waitForFunction(()=>document.querySelector('#traffic-group').value==='devices');
 if(role==='admin'){
  await page.evaluate(()=>{
   const row=trafficCatalog[0];
   trafficOptions([...trafficCatalog,{...row,device_id:'other-device',user_id:'other',device_name:'Tablet',username:'Bob'}]);
  });
  assert.equal(await sel('#traffic-device option[value=other-device]').count(),0);
  await sel('#traffic-user').selectOption('other');
  assert.equal(await sel('#traffic-device option[value=phone]').count(),0);
  assert.equal(await sel('#traffic-device option[value=other-device]').count(),1);
  await sel('[data-view="servers"]').click();
  const x=sel('#servers [data-key="x"]');
  await x.locator('.host-status').waitFor();
  assert.match(await x.locator('.host-status').textContent(),/RAM · Xray 128 МиБ · Caddy 32 МиБ/);
  const probe=x.locator('.host-status .host-probe');
  assert.match(await probe.innerText(),/С NAS · IP в DNS совпадает · HTTPS отвечает/);
  assert.doesNotMatch(await probe.innerText(),/контрольный/);
  assert.equal(await sel('#servers [data-key="a"] .host-probe').count(),0);
  await x.locator('.host-history > summary').click();
  await x.locator('.host-history select').selectOption('hour');
  const area=x.locator('.plot-area').first();
  await area.waitFor();
  assert.equal(await x.locator('.plot-ticks').count(),3);
  assert.equal(await x.locator('.plot-values').count(),3);
  // The SSH failure continued but the independent HTTPS result changed.
  assert.equal(await x.locator('.plot-failed').count(),6);
  assert.equal(await x.locator('.plot-unobserved').count(),3);
  assert.doesNotMatch(await x.textContent(),/AWG|Amnezia|NaN|undefined/);
  assert.equal(await x.locator('.xray-egress').textContent(),'прямой выход');
  assert.match(await x.locator('.host-event').first().innerText(),/SSH[\s\S]*нет соединения с портом HTTPS · контрольный сайт отвечает/);
  await x.locator('.host-events summary').click();
  await x.locator('.host-event-list').waitFor();
  assert.match(await x.locator('.host-event-list .host-event').first().innerText(),/HTTPS отвечает/);
  assert.equal(await x.locator('.host-event.unknown .host-probe').count(),0);
  await x.locator('.host-events summary').click();
  await area.focus();
  await page.keyboard.press('End');
  for(let i=xHistory.length-1;i>37;i--)await page.keyboard.press('ArrowLeft');
  assert.match(await area.getAttribute('aria-valuetext'),/нет соединения с портом HTTPS/);
  await page.keyboard.press('Home');
  await page.keyboard.press('ArrowRight');
  assert.equal(await area.getAttribute('aria-valuenow'),'1');
  stamp=at(0);
  await page.evaluate(()=>loadServers());
  assert.equal(await x.locator('.host-history select').inputValue(),'hour');
  assert.equal(await area.getAttribute('aria-valuenow'),'1');
  assert.ok(await area.evaluate(el=>document.activeElement===el));
  await assertLayout('servers');
  assert.equal(memoryChecks,0);
  const check=x.getByRole('button',{name:'Диагностика памяти'});
  const dialog=page.getByRole('dialog',{name:'Диагностика памяти'});
  await x.locator('.server-settings > summary').click();
  await check.click();
  await dialog.getByText('64 МиБ').waitFor();
  assert.match(await dialog.innerText(),/Xray · RSS 768 МиБ/);
  assert.match(await dialog.innerText(),/Ядро Linux/);
  assert.match(await dialog.innerText(),/720 МиБ/);
  assert.match(await dialog.innerText(),/67 МиБ/);
  assert.match(await dialog.innerText(),/Не задан/);
  assert.match(await dialog.innerText(),/Отключена/);
  assert.match(await dialog.innerText(),/256 МиБ/);
  assert.equal(await dialog.evaluate(el=>el.scrollWidth<=el.clientWidth+1),true);
  if(process.env.CUCHI_SCREENSHOTS)await dialog.screenshot({path:path.join(process.env.CUCHI_SCREENSHOTS,'memory-'+width+'.png')});
  await page.keyboard.press('Escape');
  await dialog.waitFor({state:'hidden'});
  memory.previous={available:false};
  memory.containers=null;
  memory.kills=null;
  await check.click();
  await dialog.getByText('Журнал предыдущей загрузки недоступен.').waitFor();
  assert.equal(await dialog.getByText('Нет данных о контейнере').count(),2);
  assert.doesNotMatch(await dialog.innerText(),/RSS|NaN|undefined|нет записей/);
  await dialog.getByRole('button',{name:'Закрыть'}).click();
  await check.click();
  await dialog.getByRole('alert').filter({hasText:'Сервер не успел завершить проверку памяти'}).waitFor();
  assert.equal(await dialog.locator('#memory-report').innerText(),'');
  await page.keyboard.press('Escape');
  assert.equal(memoryChecks,3);
  latestCheck={error:'ssh_connect_failed',reachability:down,succeeded_at:at(8),failed_since:at(7)};
  await page.evaluate(()=>loadServers());
  const warning=x.locator('.host-status .host-warning');
  assert.match(await warning.innerText(),/SSH-портом/);
  assert.match(await probe.innerText(),/контрольный сайт отвечает/);
  assert.ok((await probe.innerText()).includes(await page.evaluate(t=>dateLabel(t),stamp)));
  assert.equal(await x.locator('.metric-grid').count(),0);
  await assertLayout('servers');
  for(const [error,reachability,match] of [
   ['memory_pressure',{...success,diagnosis:'server',ssh:'memory_pressure'},/оперативной памяти/],
   ['host_key_mismatch',{...success,diagnosis:'server',ssh:'host_key_mismatch'},/Ключ SSH не совпадает/],
   ['net_dns',{...success,diagnosis:'dns',dns:'mismatch'},/DNS указывает на другой IP · HTTPS по IP отвечает/],
   ['net_site',{...success,diagnosis:'site',site:'tls'},/ошибка TLS на сайте VPS/],
   ['net_network',{...down,diagnosis:'network',control:'dns'},/ошибка DNS контрольного сайта/]
  ]){
   latestCheck={error,reachability};
   await page.evaluate(()=>loadServers());
   assert.match(await x.locator('.host-status').innerText(),match);
  }
  latestCheck={reachability:success};
  const a=sel('#servers [data-key="a"]');
  const awgStatus=a.locator('.warp-status'),xrayStatus=x.locator('.warp-status');
  const reload=()=>page.evaluate(()=>loadServers());
  servers[0].egress_mode=xray.egress_mode='warp';
  await reload();
  assert.equal(await sel('.warp-status').count(),0);
  servers[0].applied_egress_mode=xray.applied_egress_mode='warp';
  awgHealth.warp={protocol:'awg',checked_at:at(2),result:'ok',successes:2};
  xrayHealth.warp={protocol:'xhttp',checked_at:null,result:''};
  await reload();
  assert.match(await awgStatus.innerText(),/WARP · AmneziaWG · Выход подтверждён/);
  assert.doesNotMatch(await a.locator('.host-status').innerText(),/Туннель, DNS/);
  assert.equal(await awgStatus.locator('time').getAttribute('datetime'),at(2));
  assert.match(await xrayStatus.innerText(),/Проверок пока нет/);
  const reconnect=server=>server.getByRole('button',{name:'Переподключить WARP',exact:true});
  const warpDialog=sel('#egress-dialog');
  const confirm=warpDialog.getByRole('button',{name:'Переподключить',exact:true});
  const tools=x.locator('.warp-tools');
  const checks=tools.locator(':scope > .warp-controls li');
  const previous=tools.locator('.warp-last-failure');
  const sample={external_ip:'203.0.113.56',trace_ip:'192.0.2.11'};
  xrayHealth.warp={...xrayHealth.warp,...sample,checked_at:at(1),result:'partial',tested:3,passed:1,
   ip_history:[{...sample,at:at(1)},{at:at(6),trace_ip:'192.0.2.10'}]};
  await reload();
  assert.match(await xrayStatus.innerText(),/Часть сайтов недоступна · Внешние проверки 1 из 3/);
  assert.equal(await checks.count(),0);
  Object.assign(xrayHealth.warp,{controls:['aws'],last_failure:{checked_at:at(1),result:'partial',tested:3,passed:1,controls:['aws']}});
  await reload();
  assert.deepEqual(await checks.allTextContents(),['✕ Google','✕ Apple','✓ AWS']);
  assert.equal(await previous.count(),0);
  assert.match(await tools.innerText(),/203\.0\.113\.56/);
  assert.equal(await tools.locator('time').getAttribute('datetime'),at(1));
  assert.equal(await tools.evaluate(e=>e.scrollWidth<=e.clientWidth+1),true);
  if(process.env.CUCHI_SCREENSHOTS)await x.getByRole('group',{name:'Выход в интернет · Xray'}).screenshot({path:path.join(process.env.CUCHI_SCREENSHOTS,'warp-'+width+'.png')});
  await tools.getByRole('button',{name:'История IP'}).click();
  const log=page.getByRole('dialog',{name:'История IP'});
  const entries=log.locator('li');
  assert.equal(await entries.count(),2);
  assert.equal(await entries.first().locator('time').getAttribute('datetime'),at(1));
  assert.deepEqual(await entries.first().locator('dd').allTextContents(),[sample.external_ip,sample.trace_ip]);
  assert.deepEqual(await entries.last().locator('dd').allTextContents(),['—','192.0.2.10']);
  assert.equal(await log.evaluate(el=>el.scrollWidth<=el.clientWidth+1),true);
  if(process.env.CUCHI_SCREENSHOTS)await log.screenshot({path:path.join(process.env.CUCHI_SCREENSHOTS,'warp-log-'+width+'.png')});
  await page.keyboard.press('Escape');
  await reconnect(x).click();
  assert.match(await warpDialog.innerText(),/Запад.*Xray/);
  assert.match(await warpDialog.innerText(),/Смена внешнего IP не гарантирована/);
  assert.equal(await warpDialog.locator('[name=accept_terms]').isDisabled(),true);
  assert.equal(await warpDialog.evaluate(el=>el.scrollWidth<=el.clientWidth+1),true);
  await warpDialog.getByRole('button',{name:'Отмена'}).click();
  assert.equal(reconnects.length,0);
  await reconnect(x).click();
  await confirm.click();
  await warpDialog.getByText('Дождитесь следующей попытки').waitFor();
  await confirm.click();
  await warpDialog.getByText('Сервер занят').waitFor();
  await confirm.click();
  await tools.getByText('Переподключение в очереди').waitFor();
  assert.equal(await reconnect(x).isDisabled(),true);
  assert.deepEqual(reconnects,Array(3).fill(['/api/admin/servers/x/warp/reconnect','POST','token',{protocol:'xhttp'}]));
  const scrollY=await page.evaluate(()=>window.scrollY);
  for(const [status,label] of [['running',/Переподключаем/],['verifying',/Проверяем выход/],['failed',/Попытка не удалась/]]){
   xrayHealth.warp.reconnect_state=status;
   xrayHealth.warp.automatic=true;
   xrayHealth.warp.reconnect_at=at(0);
   xrayHealth.warp.next_allowed_at=at(-2);
   if(status==='failed')xrayHealth.warp.reconnect_error='host_key_mismatch';
   await reload();
   assert.match(await tools.innerText(),label);
   assert.match(await tools.innerText(),/Автоматически/);
   assert.equal(await reconnect(x).isDisabled(),true);
   assert.ok(Math.abs((await page.evaluate(()=>window.scrollY))-scrollY)<3);
  }
  assert.match(await tools.innerText(),/Вручную можно повторить с/);
  assert.match(await tools.innerText(),/Ключ SSH не совпадает/);
  assert.match(await xrayStatus.innerText(),/Попытка не удалась · Ключ SSH не совпадает/);
  const failure={checked_at:at(0),result:'data',tested:3,passed:0,controls:[]};
  Object.assign(xrayHealth.warp,failure,{last_failure:failure,next_allowed_at:at(1),reconnect_error:'data',retry_at:at(-5),
   auto_attempts:1,incident_id:'still-open',trace_ip:'',external_ip:''});
  await reload();
  assert.match(await xrayStatus.innerText(),/Cloudflare не подтвердил выход через WARP · Внешние проверки 0 из 3/);
  assert.match(await tools.innerText(),/Cloudflare не подтвердил выход через WARP/);
  assert.deepEqual(await checks.allTextContents(),['✕ Google','✕ Apple','✕ AWS']);
  assert.match(await tools.innerText(),/Автоматических попыток за время сбоя · 1 · Проверка перед автоповтором/);
  assert.equal(await reconnect(x).isEnabled(),true);
  assert.equal(await previous.count(),0);
  if(process.env.CUCHI_SCREENSHOTS)await tools.screenshot({path:path.join(process.env.CUCHI_SCREENSHOTS,'warp-retry-'+width+'.png')});
  Object.assign(xrayHealth.warp,{retry_limited:true,auto_attempts:3,controls:null});
  await reload();
  assert.match(await tools.innerText(),/Достигнут часовой лимит автоповторов · Проверка перед автоповтором/);
  assert.equal(await checks.count(),0);
  assert.equal(await reconnect(x).isEnabled(),true);
  Object.assign(xrayHealth.warp,{retry_limited:false,retry_at:null,controls:['apple','aws','google'],passed:3});
  await reload();
  assert.doesNotMatch(await tools.innerText(),/Проверка перед автоповтором/);
  assert.match(await xrayStatus.innerText(),/Cloudflare не подтвердил выход через WARP · Внешние проверки 3 из 3/);
  assert.deepEqual(await checks.allTextContents(),['✓ Google','✓ Apple','✓ AWS']);
  Object.assign(xrayHealth.warp,sample,{checked_at:at(0),last_failure:{...failure,checked_at:at(2)},
   result:'ok',passed:2,controls:['aws','apple'],reconnect_state:'recovered',reconnect_error:''});
  await reload();
  assert.match(await xrayStatus.innerText(),/ждём повторного подтверждения · Внешние проверки 2 из 3/);
  assert.match(await tools.innerText(),/Ждём подтверждения восстановления/);
  assert.doesNotMatch(await tools.innerText(),/прошло успешно/);
  assert.equal(await tools.evaluate(e=>e.scrollWidth<=e.clientWidth+1),true);
  Object.assign(xrayHealth.warp,{incident_id:'',auto_attempts:0});
  await reload();
  assert.match(await xrayStatus.innerText(),/Выход подтверждён · Внешние проверки 2 из 3/);
  assert.match(await tools.innerText(),/Переподключение прошло успешно/);
  assert.match(await previous.innerText(),/Последний сбой/);
  assert.match(await previous.innerText(),/Cloudflare не подтвердил выход через WARP · Внешние проверки 0 из 3/);
  assert.equal(await previous.locator('time').getAttribute('datetime'),at(2));
  assert.deepEqual(await previous.locator('li').allTextContents(),['✕ Google','✕ Apple','✕ AWS']);
  assert.deepEqual(await checks.allTextContents(),['✕ Google','✓ Apple','✓ AWS']);
  assert.equal(await tools.evaluate(e=>e.scrollWidth<=e.clientWidth+1),true);
  if(process.env.CUCHI_SCREENSHOTS)await tools.screenshot({path:path.join(process.env.CUCHI_SCREENSHOTS,'warp-recovered-'+width+'.png')});
  assert.equal(await reconnect(x).isEnabled(),true);
  const diagnostics={
   cause:'healthy',dns:{'1.1.1.1':'timeout','1.0.0.1':'ok','8.8.8.8':'ok'},
   https:{trace:'timeout',trace_alt:'ok',numeric:'ok',apple:'ok',google:'http_403',aws:'ok'},
   metrics:{rx_bytes:2**35,tx_bytes:2**30,udp_in_errors:0,udp_buffer_errors:0,rx_dropped:123,tx_dropped:0}
  };
  const prior={...failure,checked_at:at(2),diagnostics:{cause:'dns',
   dns:{'1.1.1.1':'timeout','1.0.0.1':'timeout','8.8.8.8':'invalid'},
   https:{trace:'timeout',trace_alt:'timeout',numeric:'ok',apple:'dns',google:'dns',aws:'dns'}}};
  const older={...failure,checked_at:at(3),diagnostics:{cause:'transport',https:{numeric:'connect',trace:'timeout'}}};
  Object.assign(xrayHealth.warp,{diagnostics,last_failure:prior,recent_failures:[prior,older]});
  Object.assign(awgHealth.warp,{diagnostics:{...diagnostics,metrics:{...diagnostics.metrics,handshake_age_seconds:0}},
   tested:3,passed:3,controls:['apple','aws','google']});
  await reload();
  assert.match(await checks.last().innerText(),/DNS · 2 из 3/);
  const panel=tools.locator('.warp-diagnostics'),historyRows=panel.locator('.warp-failure');
  await panel.locator(':scope > summary').click();
  assert.match(await panel.innerText(),/8\.8\.8\.8/);
  assert.match(await panel.innerText(),/HTTP 403/);
  assert.match(await panel.innerText(),/Google по IP/);
  assert.match(await panel.innerText(),/Счётчики контейнера Xray/);
  assert.doesNotMatch(await panel.innerText(),/WireGuard/);
  assert.equal(await previous.count(),0);
  assert.equal(await historyRows.count(),2);
  assert.equal(await historyRows.first().locator('time').getAttribute('datetime'),at(2));
  assert.match(await historyRows.last().innerText(),/Туннель не отвечает/);
  await historyRows.first().locator('summary').click();
  assert.match(await historyRows.first().innerText(),/Сбой DNS/);
  assert.match(await historyRows.first().innerText(),/Ошибка DNS/);
  assert.doesNotMatch(await historyRows.first().innerText(),/Счётчики/);
  assert.equal(await tools.evaluate(e=>e.scrollWidth<=e.clientWidth+1),true);
  diagnostics.metrics.rx_bytes=2**36;
  await reload();
  assert.match(await panel.innerText(),/64 ГиБ/);
  assert.equal(await historyRows.first().locator('.warp-measurements').isVisible(),true);
  if(process.env.CUCHI_SCREENSHOTS)await panel.screenshot({path:path.join(process.env.CUCHI_SCREENSHOTS,'warp-diagnostics-'+width+'.png')});
  Object.assign(xrayHealth.warp,prior,{recent_failures:[prior,older]});
  await reload();
  assert.match(await xrayStatus.innerText(),/Сбой DNS/);
  assert.match(await xrayStatus.innerText(),/Cloudflare не подтвердил выход/);
  assert.equal(await historyRows.count(),1);
  assert.equal(await panel.locator(':scope > .warp-measurements').isVisible(),true);
  assert.match(await panel.innerText(),/автоматически не перезапускается/);
  assert.match(await checks.last().innerText(),/DNS · 0 из 3/);
  Object.assign(xrayHealth.warp,older,{recent_failures:[older]});
  await reload();
  assert.match(await xrayStatus.innerText(),/Туннель не отвечает/);
  assert.doesNotMatch(await panel.innerText(),/автоматически не перезапускается/);
  assert.equal(await historyRows.count(),0);
  await panel.locator(':scope > summary').click();
  await a.locator('.server-settings > summary').click();
  const awgDiagnostics=a.locator('.warp-diagnostics');
  await awgDiagnostics.locator('summary').click();
  assert.match(await awgDiagnostics.innerText(),/Счётчики AmneziaWG/);
  assert.match(await awgDiagnostics.innerText(),/Получено \(WG\)/);
  assert.match(await awgDiagnostics.innerText(),/WireGuard · 0 с/);
  assert.equal(await awgDiagnostics.evaluate(e=>e.scrollWidth<=e.clientWidth+1),true);
  await reconnect(a).click();
  assert.match(await warpDialog.innerText(),/Север.*AmneziaWG/);
  await confirm.click();
  await a.locator('.warp-tools').getByText('Переподключение в очереди').waitFor();
  assert.deepEqual(reconnects.at(-1),['/api/admin/servers/a/warp/reconnect','POST','token',{protocol:'awg'}]);
  await a.locator('.server-settings > summary').click();
  for(const [result,expected] of [
   ['off',/запрос прошёл без WARP/],['data',/Не удалось подтвердить выход/],
   ['host_key_mismatch',/Ключ SSH не совпадает/],['management',/проверку по SSH/],
   ['configuration',/настройками/],['skipped',/пропущена/],['ok',/Выход подтверждён/]
  ]){
   xrayHealth.warp={protocol:'xhttp',checked_at:at(1),result};
   await reload();
   assert.match(await xrayStatus.innerText(),expected);
   assert.equal(await xrayStatus.locator('time').getAttribute('datetime'),at(1));
   assert.equal(await xrayStatus.evaluate(s=>s.classList.contains('host-warning')),!['ok','skipped'].includes(result));
  }
  xrayHealth.warp.incident_id='pending';
  await reload();
  assert.match(await xrayStatus.innerText(),/ждём повторного подтверждения/);
  xrayHealth.warp={protocol:'xhttp',checked_at:at(16),result:'ok'};
  awgHealth.warp={protocol:'awg',checked_at:at(1),result:'data',failures:3,incident_id:'active'};
  await reload();
  assert.match(await xrayStatus.innerText(),/Нет свежей проверки/);
  assert.doesNotMatch(await xrayStatus.innerText(),/Выход подтверждён/);
  assert.equal(await xrayStatus.locator('time').getAttribute('datetime'),at(16));
  assert.equal(await sel('.warp-status.host-warning').count(),2);
  await assertLayout('servers');
  xrayHealth.maintenance_until=at(-10);
  servers[0].applied_egress_mode=servers[0].egress_mode='direct';
  await reload();
  assert.equal(await sel('.warp-status').count(),0);
  assert.match(await x.locator('.host-status').innerText(),/Обслуживание до/);
  assert.equal(await reconnect(x).isDisabled(),true);
  assert.equal(await a.locator('.warp-tools').count(),0);
  assert.match(await a.locator('.host-status').innerText(),/Туннель, DNS/);
  delete xrayHealth.maintenance_until;
  xray.applied_egress_mode=xray.egress_mode='direct';
  await reload();
  assert.equal(await xrayStatus.count(),0);
  assert.equal(await sel('.warp-tools').count(),0);
  servers.push({...base,id:'out',name:'Выходной',hostname:'192.0.2.3',vpn_state:'checked',outbound:{state:'ready',port:51820,links:0,applied_at:at(2)}});
  const listener=sel('#servers [data-key="out"] .host-status');
  stamp=at(1);
  await reload();
  assert.match(await listener.innerText(),/Ожидаем проверку WireGuard/);
  exitCheck={error:'outbound_unverified',latest:{...points.at(-1),outbound_listener:false}};
  await reload();
  assert.match(await listener.innerText(),/Не удалось подтвердить работу WireGuard/);
  assert.doesNotMatch(await listener.innerText(),/WireGuard слушает/);
  exitCheck={latest:{...points.at(-1),outbound_listener:true}};
  await reload();
  assert.match(await listener.innerText(),/WireGuard слушает UDP\/51820/);
  assert.doesNotMatch(await listener.innerText(),/AWG|Xray/);
  assert.equal(await sel('.host-status').filter({hasText:'WireGuard слушает'}).count(),1);
  servers.at(-1).outbound.applied_at=at(0);
  await reload();
  assert.doesNotMatch(await listener.innerText(),/WireGuard слушает/);
  servers.pop();
  await sel('[data-view="notifications"]').click();
  const cards=sel('#notifications .notice-card');
  await cards.first().waitFor();
  assert.equal(await cards.count(),notices.length);
  const expected=[/Сайт отвечает/,/адрес VPS/,/сеть и DNS на NAS/,/консоли провайдера/,/проверку HTTPS/,/состоянии сервера и контейнеров/,/Причина сбоя/,/Три проверки/,/Две проверки/];
  for(const [i,match] of expected.entries()){
   assert.match(await cards.nth(i).innerText(),match);
   assert.doesNotMatch(await cards.nth(i).innerText(),/VPN/);
  }
  for(const [i,[,,match]] of warpNotices.entries()){
   const card=cards.nth(warpStart+i);
   assert.match(await card.innerText(),match);
   assert.equal(await card.getByRole('button',{name:'К серверу'}).count(),1);
  }
  assert.doesNotMatch(await sel('#notifications').innerText(),/блокиров|undefined/);
  assert.match(await cards.nth(-2).innerText(),/Проблема с VPN/);
  assert.match(await cards.last().innerText(),/VPN восстановлен/);
  for(const name of ['outages','recovery','operations']){
   assert.match(await sel('#push-preferences label:has([name='+name+'])').innerText(),/WARP/);
  }
  await sel('#push-preferences button:enabled').waitFor();
  await sel('#push-preferences [name=recovery]').uncheck();
  await sel('#push-preferences button').click();
  await sel('#toast').getByText('Настройки уведомлений сохранены').waitFor();
  assert.deepEqual(preferences,{outages:true,recovery:false,operations:true,reminders:true});
  await assertLayout('notifications');
  await cards.nth(warpStart).getByRole('button',{name:'К серверу'}).click();
  await page.waitForFunction(()=>document.activeElement.dataset.key==='x');
 }else{
  assert.equal(await sel('.host-probe').count(),0);
  await sel('[data-view="notifications"]').click();
  await sel('#push-preferences button:enabled').waitFor();
  assert.doesNotMatch(await sel('#notifications-view').innerText(),/WARP|К серверу|Проблема с VPN|Сбои VPN|Восстановление|VPN восстановлен|Недоступность серверов/);
  assert.deepEqual(await sel('#notifications .notice-card h2').allTextContents(),['Пора обновить профили','Обновите профиль AmneziaWG','Доступен новый Xray-сервер','Проверка уведомлений']);
  const form=sel('#push-preferences');
  assert.equal(await form.getByRole('checkbox').count(),1);
  assert.equal(await form.locator('input:disabled:not(:checked)').count(),3);
  const reminders=form.getByRole('checkbox',{name:/Напоминания о профилях/});
  assert.equal(await reminders.isChecked(),true);
  await reminders.uncheck();
  await form.getByRole('button').click();
  await sel('#toast').getByText('Настройки уведомлений сохранены').waitFor();
  assert.deepEqual(preferences,{reminders:false});
  await sel('#test-push').click();
  await sel('#push-test-status').getByText(/Тест в очереди/).waitFor();
  assert.equal(testCount,1);
  assert.equal(await reminders.isChecked(),false);
  await assertLayout('notifications');
  userNotices=legacyNotices;
  await page.evaluate(()=>loadNotifications());
  assert.equal(await sel('#notifications .empty-state').isVisible(),true);
 }
 assert.deepEqual(errors,[]);
 console.log(width,colorScheme,role,'monitoring passed');
 await context.close();
}
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROME,headless:true});
 try{
  for(const settings of [[1360,'admin','light'],[390,'admin','dark'],[320,'admin','light'],[768,'user','dark'],[390,'user','light']])await run(browser,...settings);
 }finally{await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
