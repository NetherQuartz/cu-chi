'use strict';
let serverFilter='live',deviceLoad=0,serverLoad=0;
const adminView=()=>state.me?.user.role==='admin';

function actionButton(label,action,style='secondary'){
 const b=node('button','button '+style,label);
 b.type='button';
 b.addEventListener('click',async()=>{
  if(b.disabled)return;
  b.disabled=true;
  try{await action();}catch(e){notify(e.message);}finally{b.disabled=false;}
 });
 return b;
}
function iconAction(label,path,action){
 const button=actionButton('',action,'tool-icon');
 button.setAttribute('aria-label',label);
 button.title=label;
 const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg'),shape=document.createElementNS(ns,'path');
 svg.setAttribute('viewBox','0 0 24 24');
 svg.setAttribute('aria-hidden','true');
 shape.setAttribute('d',path);
 svg.append(shape);button.append(svg);
 return button;
}
function statusTag(label,tone=''){
 return node('span','status-tag '+tone,label);
}
function disclosure(label,content){
 const block=node('details','profile-cleanup');
 block.append(node('summary','',label),content);
 return block;
}
// Keep the visible card nearest the top in place even if earlier cards grow,
// arrive or disappear. At the list header leave new items and filters visible.
function inventoryAnchor(root,items){
 if(window.scrollY<=0)return;
 const list=root.getBoundingClientRect();
 if(!list.height)return;
 if(list.top>=0)return {node:root,top:list.top};
 const ids=new Set(items.map(item=>item.id));
 let anchor;
 for(const card of root.children){
  const {top,bottom}=card.getBoundingClientRect();
  if(top>=innerHeight)break;
  if(bottom<=0||!ids.has(card.dataset.key))continue;
  if(!anchor||Math.abs(top)<Math.abs(anchor.top))anchor={id:card.dataset.key,top};
  if(top>=0)break;
 }
 return anchor;
}
// Keep open sections and keyboard focus when a background refresh changes data.
function updateInventory(root,items,render){
 const fragment=document.createDocumentFragment(),previous=new Map([...root.children].map(c=>[c.dataset.key,c]));
 const focus=document.activeElement,anchor=inventoryAnchor(root,items);
 let replacement;
 for(const item of items){
  const card=render(item),prior=previous.get(item.id);
  card.dataset.key=item.id;
  if(anchor&&item.id===anchor.id)anchor.node=card;
  if(prior){
   const expanded=new Set($$('details[open] > summary',prior).map(el=>el.textContent));
   for(const el of $$('details > summary',card))if(expanded.has(el.textContent))el.parentElement.open=true;
   if(prior.contains(focus)){
    const label=el=>el.getAttribute('aria-label')||el.textContent;
    replacement=$$('button,summary,a',card).find(el=>label(el)===label(focus));
   }
  }
  fragment.append(card);
 }
 root.replaceChildren(fragment);
 replacement?.focus({preventScroll:true});
 if(anchor?.node){
  const delta=anchor.node.getBoundingClientRect().top-anchor.top;
  if(Math.abs(delta)>0.5)window.scrollBy(0,delta);
 }
}
function matches(query,...fields){
 return fields.join(' ').toLocaleLowerCase().includes(query.trim().toLocaleLowerCase());
}
async function loadDevices(){
 const request=++deviceLoad;
 const result=await Promise.all(['/api/devices','/api/profiles','/api/vpn','/api/services','/api/health','/api/xray'].map(path=>api(path)));
 if(request!==deviceLoad||!state.me)return;
 [state.devices,state.profiles,state.vpn,state.services,state.health,state.xray]=result;
 if(adminView())fillDeviceOwners(state.devices);
 renderDevices();
}
function resetDeviceFilters(){
 $('#device-search').value='';
 if(adminView())fillDeviceOwners(state.devices,state.me.user.id);
}
function fillDeviceOwners(devices,selected=$('#device-owner').value){
 const select=$('#device-owner'),me=state.me.user;
 const owners=new Map(devices.map(d=>[d.user_id,d.owner]));
 owners.delete(me.id);
 const others=[...owners].sort((a,b)=>a[1].localeCompare(b[1],'ru'));
 const items=[[me.id,me.username+' (вы)'],['','Все пользователи'],...others];
 // Leave the native picker open when polling returns the same owners.
 if(select.length!==items.length||items.some(([id,name],i)=>select[i].value!==id||select[i].text!==name)){
  select.replaceChildren(...items.map(([id,name])=>new Option(name,id)));
 }
 const value=selected===''||owners.has(selected)?selected:me.id;
 if(select.value!==value)select.value=value;
 select.disabled=false;
}
function visibleDevices(){
 const owner=adminView()&&$('#device-owner').value;
 return owner?state.devices.filter(d=>d.user_id===owner):state.devices;
}
$('#device-owner').addEventListener('change',renderDevices);
$('#device-search').addEventListener('input',renderDevices);
let deviceSnapshot;
function renderDevices(){
 if(!state.xray||!state.me)return;
 const query=$('#device-search').value,devices=visibleDevices();
 const visible=devices.filter(d=>matches(query,d.name,d.owner,platforms[d.platform]));
 const snapshot=JSON.stringify([visible,state.profiles,state.xray,state.services,state.vpn,state.health,$('#device-owner').value,query,devices.length,Math.floor(Date.now()/60000)]);
 if(snapshot===deviceSnapshot)return;
 $('#device-empty').hidden=visible.length>0;
 $('#device-empty h2').textContent=devices.length?'Ничего не найдено':'Пока нет устройств';
 $('#empty-add-device').hidden=devices.length>0;
 $('#nav-count').textContent=devices.length;
 $('#nav-count').hidden=false;
 $('#device-summary').textContent=query?`Найдено ${visible.length} из ${devices.length}`:`Всего ${devices.length}`;
 updateInventory($('#devices'),visible,deviceCard);
 deviceSnapshot=snapshot;
}
function deviceCard(device){
 const card=node('article','device-card'),head=node('header','inventory-head');
 const icon=node('span','platform-icon');
 icon.setAttribute('aria-hidden','true');
 icon.append(node('span',`os-logo os-${Object.hasOwn(platforms,device.platform)?device.platform:'gateway'}`));
 const name=node('div','identity');
 const detail=[platforms[device.platform],adminView()&&!$('#device-owner').value?device.owner:''].filter(Boolean).join(' · ');
 name.append(node('h3','',device.name),node('p','muted small',detail));
 head.append(icon,name,iconAction(`Статистика · ${device.name}`,'M4 20V4m0 16h16M8 16v-5m5 5V6m5 10V9',()=>openDeviceTraffic(device.id)));
 card.append(head);
 if(device.managed_gateway){
  if(adminView())head.append(actionButton('К шлюзам',()=>changeView('gateways')));
  const activity=node('div','gateway-activity');
  showActivity(activity,device.awg_activity,'AmneziaWG');
  showActivity(activity,device.xray_activity,'Xray');
  if(activity.childElementCount)card.append(activity);
  return card;
 }
 const profiles=state.profiles.filter(p=>p.device_id===device.id);
 const grant=state.xray.devices.find(d=>d.device_id===device.id);
 const remove=iconAction(`Удалить ${device.name}`,'M3 6h18M9 6V3h6v3m-10 0 1 15h12l1-15M10 10v7m4-7v7',()=>{
  state.deleting=device.id;
  const owner=device.user_id!==state.me.user.id?` (${device.owner})`:'';
  const warning=profiles.length||grant||state.xray.archived_servers?.[device.id]?
   ' Панель закроет доступ к профилям и подписке сразу. Пока VPS не подтвердит отзыв, импортированные ключи могут продолжать работать. На удалённых VPS отзовите их вручную.':'';
  $('#delete-description').textContent=`Удалить «${device.name}»${owner} из кабинета?${warning}`;
  openDialog('delete');
 });
 remove.classList.add('delete-device');
 head.append(remove);
 const sections=node('div','protocols');
 sections.append(awgSection(device,profiles));
 if(device.platform!=='gateway')sections.append(xraySection(device,grant));
 card.append(sections);
 return card;
}
function protocolSection(name,status,tone){
 const box=node('section','protocol'),top=node('div','protocol-head');
 top.append(node('h4','',name),statusTag(status,tone));
 const info=node('div','protocol-info'),controls=node('div','card-actions');
 box.append(top,info,controls);
 return {box,info,controls};
}
const activityTime=new Intl.DateTimeFormat('ru-RU',{dateStyle:'short',timeStyle:'short'});
function showActivity(parent,activity,protocol='',configured=false){
 if(!activity||(!configured&&!activity.last_seen&&!activity.observed))return;
 const online=activity.online&&activity.observed&&activity.last_seen;
 const line=node('p','device-activity'+(online?' online':''));
 const prefix=protocol?protocol+' · ':'';
 if(activity.last_seen){
  const stamp=node('time','',activityTime.format(new Date(activity.last_seen)));
  stamp.dateTime=activity.last_seen;
  line.append(prefix+(online?'В сети':'Был в сети')+' · ',stamp);
 }else{
  line.textContent=prefix+(activity.observed?'Пока без активности':'Нет данных об активности');
 }
 line.title='В сети — активность за последние 3 минуты при свежем замере. AWG учитывает рукопожатия, Xray — передачу данных. Время указано по вашему часовому поясу.';
 parent.append(line);
}
function awgSection(device,profiles){
 const current=profiles.find(p=>p.desired),ready=current?.state==='ready';
 const moved=current&&state.vpn.available&&current.server_id!==state.vpn.server_id;
 const applying=current?.state==='pending'&&!moved&&!current.needs_attention;
 const [label,tone]=!current?['Без профиля']:moved?['Перевыпустите','warning']:current.needs_attention?['Ошибка','warning']:
  applying?['Выпуск…','progress']:current.state==='archived'?['Перевыпустите','warning']:
  current.update_required?['Обновите','warning']:['Готов','positive'];
 const {box,info,controls}=protocolSection('AmneziaWG',label,tone);
 showActivity(info,device.awg_activity,'',ready);
 if(current){
  const service=state.services.find(s=>s.id===current.server_id);
  const meta=node('div','protocol-target');
  meta.append(node('span','',`${current.server_name} · v${current.revision}`));
  if(service&&(service.country_code||service.city))meta.append(locationLabel(service));
  info.append(meta);
  if(service&&ready){
   const health=state.health.find(h=>h.server_id===current.server_id);
   if(health?.incident_id||health?.maintenance_until&&new Date(health.maintenance_until)>new Date())
    info.append(node('p','small warning',serviceStatus(service)));
   else info.append(disclosure('Проверка VPN',node('p','small muted',serviceStatus(service))));
  }
  if(moved)info.append(node('p','small',`Новый сервер · ${state.vpn.server_name}`));
  if(current.needs_attention&&!moved)info.append(node('p','form-error','Администратору нужно проверить сервер.'));
 }
 if(!state.vpn.available)info.append(node('p','muted small','Нет основного сервера AWG'));
 else if(!current)info.append(node('p','muted small',state.vpn.server_name));
 if(ready){
  const download=node('a','button secondary','Скачать .conf');
  download.href=`/api/profiles/${current.id}/download`;
  controls.append(download,actionButton('QR',()=>{
   $('#qr-title').textContent=`AmneziaWG · ${device.name}`;
   $('#profile-qr').src=`/api/profiles/${current.id}/qr`;
   $('#qr-dialog').showModal();
  }));
  if(current.update_required&&!moved){
   info.append(node('p','small','Замените профиль в приложении.'));
   if(device.platform!=='gateway')controls.append(actionButton('Я обновил профиль',async()=>{
    await api(`/api/profiles/${current.id}/confirm-import`,{method:'POST',body:JSON.stringify({revision:current.signature_revision})});
    await loadDevices();
   }));
  }
 }
 if(state.vpn.available&&(moved||current?.state!=='pending'))
  controls.append(actionButton(current?'Перевыпустить':'Выпустить профиль',()=>confirmProfile(device,'issue'),moved?'primary':'secondary'));
 const revoking=profiles.filter(p=>p.state==='revoking');
 if(current||revoking.length)controls.append(actionButton('Отозвать',()=>confirmProfile(device,'revoke'),'quiet'));
 if(revoking.length){
  const servers=[...new Set(revoking.map(p=>p.server_name))].join(', ');
  box.append(disclosure('Ожидается отзыв старых ключей',node('p','small muted',`${servers}. До подтверждения отзыва ключи могут работать.`)));
 }
 const history=profiles.filter(p=>p!==current&&['archived','revoked'].includes(p.state));
 if(history.length)box.append(disclosure('Прежние профили',node('p','small muted',history.map(p=>`${p.server_name} · v${p.revision}`).join(', '))));
 return box;
}

function xraySection(device,grant){
 const {servers,preview_available,archived_servers}=state.xray;
 const preview=preview_available&&adminView()&&device.user_id===state.me.user.id;
 const history=archived_servers?.[device.id]||[];
 const active=grant?.desired?servers.filter(s=>s.applied>=grant.revision):[];
 const [status,tone]=!grant?['Без подписки']:!grant.desired?['Отзыв…']:
  active.length?['Готов','positive']:!servers.length?[preview?'Для проверки':'Нет серверов']:['Выпуск…','progress'];
 const {box,info,controls}=protocolSection('Xray',status,tone);
 showActivity(info,device.xray_activity,'',active.length>0);
 const path=`/api/devices/${device.id}/xray`;
 if(!servers.length){
  info.append(node('p','muted small',preview&&(!grant||grant.desired)?
   (grant?'Проверка доступна в разделе «Серверы»':'Доступна проверка скрытого сервера'):'Нет доступных серверов Xray'));
 }else if(!grant||grant.desired){
  const names=(active.length?active:servers).map(s=>s.name);
  info.append(node('p','protocol-target',names[0]));
  if(names.length>1)info.append(disclosure(`Ещё ${names.length-1}`,node('p','small muted',names.slice(1).join(', '))));
  if(active.length&&active.length<servers.length)info.append(node('p','small muted','Подписка обновляется'));
 }
 if(!grant&&(servers.length||preview)){
  controls.append(actionButton('Выпустить подписку',async()=>{
   await api(path,{method:'POST'});
   await loadDevices();
  }));
 }else if(grant?.desired){
  if(active.length)controls.append(actionButton('Подписка и QR',async()=>{
   const data=await api(path+'/import',{cache:'no-store'});
   if(state.view!=='devices'||!state.me||$('dialog[open]'))return;
   $('#xray-device').textContent=`${device.name} · добавьте подписку в клиент Xray`;
   $('#xray-url').value=data.subscription;
   $('#xray-links').value=data.links.join('\n');
   $('#xray-qr').src=path+'/import?qr=1';
   $('#xray-import').showModal();
  }));
  controls.append(actionButton('Отозвать',async()=>{
   if(!confirm(`Отозвать доступ Xray для «${device.name}» на всех серверах?`))return;
   await api(path,{method:'DELETE'});
   await loadDevices();
  },'quiet'));
 }
 if(history.length)box.append(disclosure('Прежние серверы',node('p','small muted',history.join(', '))));
 return box;
}

async function loadServers(){
 const request=++serverLoad;
 const result=await Promise.all(['/api/admin/servers','/api/admin/jobs','/api/admin/ssh-keys','/api/admin/monitoring','/api/health','/api/admin/xray'].map(path=>api(path)));
 if(request!==serverLoad||!adminView())return;
 [state.servers,state.jobs,state.sshKeys,state.monitors,state.health,state.xrayNodes]=result;
 renderSSHKeys();
 $('#ssh-count').textContent=state.sshKeys.length;
 renderServers();
}
$('#server-search').addEventListener('input',renderServers);
for(const button of $$('#server-filters button')){
 button.addEventListener('click',()=>{serverFilter=button.dataset.filter;renderServers();});
}
function xrayNode(server){return state.xrayNodes.find(n=>n.id===server.id);}
function inGroup(server,filter){
 if(server.deleted_at)return filter==='archive';
 switch(filter){
 case 'live':return true;
 case 'awg':return !!server.endpoint;
 case 'xray':return !!xrayNode(server);
 case 'outbound':return !!server.outbound;
 case 'new':return !server.endpoint&&!xrayNode(server)&&!server.outbound;
 default:return false;
 }
}
let serverSnapshot;
function renderServers(){
 if(!state.xrayNodes||!adminView())return;
 const query=$('#server-search').value;
 const matchesSearch=state.servers.filter(s=>matches(query,s.name,s.hostname,s.endpoint,s.city,s.country_code,xrayNode(s)?.domain));
 // Keep the default and published endpoints above old hosts.
 const rank=s=>s.is_default||xrayNode(s)?.published?0:!s.endpoint?1:2;
 const visible=matchesSearch.filter(s=>inGroup(s,serverFilter)).sort((a,b)=>rank(a)-rank(b));
 for(const b of $$('#server-filters button')){
  b.setAttribute('aria-pressed',String(b.dataset.filter===serverFilter));
  $('span',b).textContent=matchesSearch.filter(s=>inGroup(s,b.dataset.filter)).length;
 }
 $('#server-empty').hidden=visible.length>0;
 const emptyTab=serverFilter==='archive'?'Архив пуст':'Нет серверов в этой группе';
 $('#server-empty h2').textContent=query?'Ничего не найдено':emptyTab;
 $('#empty-add-server').hidden=!!query||serverFilter==='archive';
 // Routes can change when a server outside the active filter is updated.
 const snapshot=JSON.stringify([visible.map(s=>s.id),state.servers,state.xrayNodes,state.health,state.monitors,state.jobs,state.sshKeys,Math.floor(Date.now()/60000)]);
 if(serverSnapshot===snapshot)return;
 updateInventory($('#servers'),visible,serverCard);
 serverSnapshot=snapshot;
}
function renderOutboundServer(card,server,controls,tools,badges,blocked){
 const o=server.outbound;
 const checked=server.vpn_state==='checked'&&!server.vpn_error;
 const labels={new:checked?'SSH проверен':'новый',queued:'в очереди',running:'настройка',ready:'готов',failed:'ошибка'};
 const tone=o.state==='ready'?'positive':o.state==='failed'?'warning':o.state==='new'?'':'progress';
 badges.append(statusTag('Выходной сервер · '+(labels[o.state]||'нет данных'),tone));
 const detail=['WireGuard','UDP/'+o.port,'Привязки ('+o.links+')'];
 if(o.applied_at)detail.push('Последнее применение '+dateLabel(o.applied_at));
 card.append(node('p','small muted',detail.join(' · ')));
 if(o.error)card.append(node('p','form-error',egressError(o.error)));
 const ready=o.state==='ready';
 const deploy=actionButton(ready?'Применить выход заново':'Развернуть выходной сервер',()=>{
  const prompt=ready?'Активные подключения могут ненадолго прерваться.':'В панели провайдера должен быть открыт UDP-порт '+o.port+'.';
  if(confirm(`Применить настройки WireGuard на «${server.name}»? ${prompt}`))return serverAction(server.id,'outbound');
 },ready?'secondary':'primary');
 deploy.disabled=blocked||!checked;
 (ready?tools:controls).append(deploy);
}
function outboundLinks(server){
 const routes=[];
 for(const entry of state.servers){
  if(entry.deleted_at)continue;
  for(const [label,source] of [['AWG',entry],['Xray',xrayNode(entry)]]){
   if(source?.outbound_id===server.id||source?.applied_outbound_id===server.id)routes.push(label+' · '+entry.name);
  }
 }
 return routes.length?'Для удаления смените выход на этих серверах — '+routes.join(', ')+'.':'Дождитесь удаления привязок на выходном сервере.';
}
function serverCard(server){
 const card=node('article','server-card'),head=node('header','inventory-head'),name=node('div','identity');
 name.append(node('h3','',server.name));
 head.append(name);card.append(head);
 const created=node('time','server-created small muted',`Добавлен ${dateLabel(server.created_at)}`);
 if(server.created_at)created.dateTime=server.created_at;
 if(server.deleted_at){
  if(server.created_at)name.append(created);
  name.append(node('p','small muted',`Удалён ${dateLabel(server.deleted_at)}`));
  if(state.monitors.some(m=>m.server_id===server.id&&m.latest)){
   card.append(disclosure('Последние измерения',serverMonitoring(server)));
  }
  return card;
 }
 const awg=!!server.endpoint,xray=xrayNode(server),outbound=server.outbound,empty=!awg&&!xray&&!outbound;
 const job=state.jobs.find(j=>j.server_id===server.id);
 const busy=state.jobs.some(j=>j.server_id===server.id&&['queued','running'].includes(j.status));
 const labels={queued:'В очереди',running:'Выполняется',succeeded:'Выполнено',failed:'Ошибка'};
 const pending=hardeningPending(server),deployingExit=['queued','running'].includes(outbound?.state);
 const badges=node('div','server-badges');
 if(awg){
  const status=server.is_default?' · основной':server.vpn_state==='ready'?'':' · установка';
  badges.append(statusTag('AmneziaWG'+status,'positive'));
 }
 if(xray)badges.append(statusTag('Xray · '+(xray.published?'в подписках':'скрыт'),'blue'));
 if(empty)badges.append(statusTag(server.vpn_state==='checked'?'SSH проверен':'Новый'));
 if(server.hardening_enabled)badges.append(statusTag('Защита включена'));
 head.append(badges);
 const meta=node('div','server-meta');
 meta.append(node('p','server-address',`${server.ssh_user}@${server.hostname}:${server.ssh_port}`));
 if(server.country_code||server.city)meta.append(locationLabel(server));
 if(server.created_at)meta.append(created);
 card.append(meta);
 if(busy||pending)card.append(statusTag(pending?'Настраивается защита':labels[job?.status]||'Выполняется','progress'));
 if(server.hardening_state==='failed')card.append(node('p','form-error','Не удалось изменить защиту VPS'));
 if(server.vpn_error){
  if(server.vpn_error==='SSH host key fingerprint mismatch'){
   card.append(node('p','form-error','Изменился ключ SSH-хоста. Сверьте отпечаток через консоль провайдера.'));
  }else if(server.migration_cleanup){
   card.append(disclosure('Отзыв старых ключей пока не подтверждён',node('p','small muted',server.vpn_error)));
  }else if(!busy)card.append(node('p','form-error',egressError(server.vpn_error)));
 }
 const controls=node('div','card-actions');
 const settings=node('details','server-settings'),tools=node('div','card-actions');
 settings.append(node('summary','','Управление сервером'));
 const check=actionButton('Проверить SSH',()=>serverAction(server.id,'check'));
 check.disabled=busy||pending||deployingExit;
 (empty||outbound&&outbound.state!=='ready'?controls:tools).append(check);
 if(outbound)renderOutboundServer(card,server,controls,tools,badges,check.disabled);
 if(awg||empty){
  const deploy=actionButton(empty?'Развернуть AWG':'Применить AWG заново',()=>{
   state.deploying=server.id;
   const form=$('#deploy-form');
   form.elements.endpoint.value=server.endpoint||server.hostname;
   form.elements.port.value=server.vpn_port||51820;
   form.elements.endpoint.readOnly=form.elements.port.readOnly=awg;
   openDialog('deploy');
  });
  deploy.disabled=busy||pending||server.hardening_enabled&&!awg;
  (empty||server.vpn_state!=='ready'?controls:tools).append(deploy);
  if(awg){
   const route=egressSummary(server);
   card.append(node('p','small muted',`AWG 3.1 · UDP/${server.vpn_port} · ${route}`));
   if(server.vpn_state==='ready'&&!server.is_default){
    const main=actionButton('Сделать основным AWG',()=>{
     if(confirm(`Выбрать «${server.name}» для новых профилей AWG? Пользователям со старыми профилями придёт уведомление.`))return serverAction(server.id,'default');
    },'primary');
    main.disabled=busy;
    controls.append(main);
   }
   tools.append(actionButton('Маскировка AWG',()=>openSignature(server)));
  }
 }
 if(xray||empty)renderXrayServer(card,server,controls,tools,busy);
 if(controls.childElementCount)card.append(controls);
 const edit=actionButton('Редактировать',()=>openServerForm(server));
 const remove=actionButton('Удалить сервер',()=>deleteServer(server),'quiet');
 edit.disabled=pending||busy||deployingExit;
 remove.disabled=edit.disabled||outbound?.links>0;
 tools.append(edit);
 if(!empty&&(!outbound||outbound.applied_at))tools.append(maintenanceButton(server));
 tools.append(remove);
 settings.append(tools);
 if(outbound?.links>0)settings.append(node('p','small muted',outboundLinks(server)));
 const key=state.sshKeys.find(k=>k.id===server.ssh_key_id);
 const auth=server.ssh_auth_method==='password'?'Пароль':server.ssh_auth_method==='saved_key'?`Ключ «${key?.name||'Сохранённый'}»`:'Отдельный SSH-ключ';
 const pin=server.host_key_policy==='tofu'?'запомнен при первом подключении':'указан вручную';
 settings.append(disclosure(`${auth} · отпечаток хоста ${pin}`,node('code','',server.host_key_fingerprint)));
 if(xray?.applied&&!xray.activity_enabled)settings.append(node('p','small muted','Для отслеживания активности устройств один раз примените Xray заново. Подписки сохранятся.'));
 if(job)settings.append(node('p','small muted',`Последнее задание · ${labels[job.status]} · попытка ${job.attempts} · ${dateLabel(job.created_at)}`));
 renderHardening(settings,server,busy||deployingExit);
 if(awg&&server.vpn_state==='ready')settings.append(egressControl(server,busy));
 if(xray?.applied>0)settings.append(egressControl(server,busy,xray));
 card.append(settings);
 if(!empty&&(!outbound||outbound.applied_at))card.append(serverMonitoring(server));
 return card;
}
