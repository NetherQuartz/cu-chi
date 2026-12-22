// Optional browser regression test. Run with Playwright available to Node and CHROME
// set to a Chromium executable, or install the Playwright browser. No real API calls.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const path=require('node:path');
const root=path.join(__dirname,'../internal/httpapp/web');
const now=new Date().toISOString();
const base={ssh_user:'root',ssh_port:22,ssh_auth_method:'saved_key',hostname:'192.0.2.1',host_key_fingerprint:'example'};
const servers=[
 {...base,id:'a',name:'Север',endpoint:'awg.example',is_default:true,vpn_state:'ready',country_code:'FI',city:'Хельсинки',vpn_port:51820,hardening_enabled:true},
 {...base,id:'x',hostname:'192.0.2.2',name:'Запад',vpn_state:'checked'},
 {...base,id:'n',hostname:'192.0.2.3',name:'Новый',vpn_state:'new'},
 {id:'z',name:'Старый (удалён)',deleted_at:now}
];
const xray={id:'x',name:'Запад',transport:'xhttp',domain:'site.example',applied:4,revision:4,published:true};
async function run(browser,width,role,colorScheme){
 const context=await browser.newContext({viewport:{width,height:900},colorScheme,serviceWorkers:'block'});
 const page=await context.newPage(),errors=[],mutations=[];
 page.setDefaultTimeout(3800);
 page.on('pageerror',e=>{errors.push(e.message);console.error(e.message,e.stack);});
 const devices=[
  {id:'d',user_id:'me',name:'Телефон',platform:'android',owner:'Alice'},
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
   return r.fulfill({status:204});
  }
  if(url.searchParams.get('qr'))return r.fulfill({path:path.join(root,'icon-192.png')});
  const data={
   '/api/public':{dev_auth:false},'/api/me':{user:{id:'me',username:'Alice',role},csrf_token:'token'},
   '/api/devices':devices,'/api/profiles':profiles,'/api/admin/servers':servers,'/api/admin/xray':[xray],
   '/api/services':[servers[0]],'/api/health':[{server_id:'a',checked_at:now,result:'ok'}],
   '/api/xray':{devices:[{device_id:'d',revision:4,desired:true}],servers:[xray],archived_servers:{}},
   '/api/devices/d/xray/import':{subscription:'https://portal.example/sub',links:['example']},
   '/api/notifications':[ {id:'warning',kind:'job_failed',severity:'warning',operation:'host_key_mismatch',actor_names:'Alice',server_id:'a',server_name:'Север',created_at:now} ],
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
  assert.equal(await sel('#servers .server-card').count(),3);
  assert.doesNotMatch(await sel('[data-key="a"]').textContent(),/Xray/);
  assert.doesNotMatch(await sel('[data-key="x"]').textContent(),/AWG|WARP|Amnezia/);
  const x=sel('[data-key="x"]');
  await x.locator('.server-settings > summary').click();
  await page.evaluate(()=>loadServers());
  assert.equal(await x.getByText('Скрыть из подписок').isVisible(),true);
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
  await sel('[data-view="gateways"]').click();
  await sel('#gateways .device-card').waitFor();
  await assertLayout('gateways');
  assert.equal(await sel('#gateways .protocol').count(),2);
  assert.equal(await sel('#gateways select').inputValue(),'x');
  await sel('[data-view="notifications"]').click();
  await sel('#notifications .notice-card').waitFor();
  assert.match(await sel('#notifications').textContent(),/отпечаток/);
  await sel('#notifications').getByText('К серверу').click();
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
