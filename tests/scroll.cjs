// Same Playwright and CHROME setup as inventory.cjs. No requests leave the browser.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const path=require('node:path');
const root=path.join(__dirname,'../internal/httpapp/web');

async function run(browser,width){
 const context=await browser.newContext({viewport:{width,height:730},isMobile:width<600,serviceWorkers:'block'});
 const page=await context.newPage(),errors=[];
 page.setDefaultTimeout(4000);
 await page.clock.install();
 page.on('pageerror',e=>{errors.push(e.message);console.error(e.message,e.stack);});
 const devices=Array.from({length:20},(_,i)=>({id:'d'+i,user_id:'me',name:'Телефон '+i,platform:'android',owner:'Alice'}));
 const servers=devices.map((_,i)=>({id:'s'+i,name:'Сервер '+i,endpoint:'server.example',vpn_state:'ready',ssh_user:'root',hostname:'192.0.2.1',ssh_port:22}));
 const profiles=[];
 await page.route('**/*',async r=>{
  const q=r.request(),url=new URL(q.url()),p=url.pathname;
  if(url.hostname!=='127.0.0.1'){errors.push('external request');return r.abort();}
  if(!p.startsWith('/api/'))return r.fulfill({path:path.join(root,p==='/'?'index.html':p)});
  if(p==='/api/devices/d12/profiles'&&q.method()==='POST'){
   profiles.push({id:'p',device_id:'d12',desired:true,state:'pending',server_id:'s0',server_name:'Сервер 0',revision:1});
   return r.fulfill({status:204});
  }
  const data={
   '/api/public':{dev_auth:false},'/api/me':{user:{id:'me',username:'Alice',role:'admin'},csrf_token:'token'},
   '/api/devices':devices,'/api/profiles':profiles,'/api/admin/servers':servers,'/api/services':[servers[0]],
   '/api/vpn':{available:true,server_id:'s0',server_name:'Сервер 0'},'/api/xray':{devices:[],servers:[]},
   '/api/session/activity':{expires_at:'2050-01-01T00:00:00Z'},'/api/notifications/unread-count':{count:0}
  };
  return r.fulfill({json:data[p]??[]});
 });
 const frames=()=>page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done()))));
 const locate=id=>page.locator('[data-key="'+id+'"]');
 const scroll=async card=>{
  await card.evaluate(c=>c.scrollIntoView({block:'start'}));
  await frames();
  assert.ok(await page.evaluate(()=>window.scrollY)>1000);
 };
 const top=async card=>{await frames();return card.evaluate(c=>c.getBoundingClientRect().top);};
 const unchanged=async(card,before)=>{
  const after=await top(card);
  assert.ok(Math.abs(after-before)<=1,'card moved from '+before+' to '+after);
 };
 await page.goto('http://127.0.0.1:8124/');
 const device=locate('d12');
 await scroll(device);
 const issuing=await top(device);
 await device.getByText('Выпустить профиль').click();
 await page.locator('#profile-form [type="submit"]').click();
 await device.locator('.progress').waitFor();
 await unchanged(device,issuing);
 profiles[0].state='ready';
 // Other profiles above the one being viewed also finish on this poll.
 for(let i=0;i<12;i++)profiles.push({...profiles[0],id:'extra'+i,device_id:'d'+i});
 await page.clock.fastForward(5000);
 await device.getByText('Скачать .conf').waitFor();
 await unchanged(device,issuing);
 await device.getByText('Проверка VPN').click();
 await scroll(device);
 const expanded=await top(device);
 devices.unshift({...devices[0],id:'first'});
 await page.evaluate(()=>loadDevices());
 await unchanged(device,expanded);
 assert.equal(await device.locator('details[open] > summary:focus').count(),1);
 await page.evaluate(()=>scrollTo(0,0));
 await frames();
 devices.shift();
 await page.evaluate(()=>loadDevices());
 assert.equal(await page.evaluate(()=>scrollY),0);
 await page.evaluate(()=>changeView('servers'));
 const server=locate('s12');
 await scroll(server);
 await server.getByText('Управление сервером').click();
 const managing=await top(server);
 servers[2].vpn_error='Changed';
 await page.evaluate(()=>loadServers());
 await unchanged(server,managing);
 assert.equal(await server.locator('details[open] > summary:focus').count(),1);
 assert.deepEqual(errors,[]);
 console.log(width,'scroll retention passed');
 await context.close();
}
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROME});
 try{
  for(const width of [1360,390])await run(browser,width);
 }finally{await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
