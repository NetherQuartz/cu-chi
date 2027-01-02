'use strict';
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = { me: null, view: 'devices', devices: [], servers: [], deleting: null, profiles: [], vpn: {}, jobs: [], sshKeys: [], deploying: null, profileAction: null, loading: false };
const platforms = { ios: 'iOS / iPadOS', android: 'Android', windows: 'Windows', macos: 'macOS', linux: 'Linux', gateway: 'Домашний шлюз' };
const actions = { 'server.egress_warp_queued':'Запрошен выход через WARP', 'server.egress_direct_queued':'Запрошен прямой выход', 'notifications.reminded':'Отправлены напоминания', 'server.maintenance_changed':'Режим обслуживания изменён', 'server.location_changed':'Местоположение изменено', 'ssh_key.created':'SSH-ключ сохранён', 'ssh_key.deleted':'SSH-ключ удалён', 'profile.issued':'Профиль запрошен', 'profile.revocation_requested':'Запрошен отзыв профилей', 'server.check_queued':'Запрошена проверка SSH', 'server.deploy_queued':'Запрошен деплой', 'server.default_changed':'Основной сервер изменён', 'device.created': 'Устройство добавлено', 'device.deleted': 'Устройство удалено', 'server.registered': 'Сервер зарегистрирован' };
let toastTimer, renderedSSHKeys, editingServer;
actions['server.memory_check']='Запрошена диагностика памяти';
Object.assign(actions, {'server.signature_changed':'Изменена маскировка AWG','server.updated':'Сервер изменён','server.deleted':'Сервер удалён'});
function node(tag, className, text) { const el = document.createElement(tag); if (className) el.className = className; if (text !== undefined) el.textContent = text; return el; }
function notify(text) { $('#toast').textContent = text; $('#toast').hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => { $('#toast').hidden = true; }, 4000); }
async function api(path, options = {}) {
 const headers = { ...options.headers };
 if (options.body) headers['Content-Type'] = 'application/json';
 if (state.me) headers['X-CSRF-Token'] = state.me.csrf_token;
 const response = await fetch(path, { ...options, headers, credentials: 'same-origin' });
 if (response.status === 204) return null;
 const data = await response.json();
 if (!response.ok) {
  if (response.status === 401 && state.me) { state.me = null; showLogin(); $$('dialog[open]').forEach(d => d.close()); }
  throw new Error(data.error || 'Не удалось выполнить запрос');
 }
 return data;
}
function showLogin() { $('#shell').hidden = true; $('#login').hidden = false; }
async function start() {
 try {
  const publicConfig = await api('/api/public');
  $('#dev-login').hidden = !publicConfig.dev_auth; $('#sso-login').hidden = publicConfig.dev_auth;
  if (publicConfig.dev_auth) $('#login-note').textContent = 'Локальный режим разработки. Только на этом компьютере.';
  try { state.me = await api('/api/me'); } catch (error) { showLogin(); if (!error.message.includes('Войдите') && !error.message.includes('Сессия')) $('#login-error').textContent = error.message; return; }
  $('#login').hidden = true; $('#shell').hidden = false;
  const admin = state.me.user.role === 'admin';
  $$('[data-admin]').forEach(el => { el.hidden = !admin; if (el.tagName === 'OPTION') el.disabled = !admin; });
  $('#username').textContent = state.me.user.username; $('#role').textContent = admin ? 'Администратор' : 'Пользователь';
  $('#avatar').textContent = state.me.user.username.slice(0, 1).toUpperCase(); $('#dev-badge').hidden = !state.me.dev_auth;
  resetDeviceFilters();
  await changeView(new URLSearchParams(location.search).get('view')||'devices',{history:'replace'});
  if(state.view!=='devices')api('/api/devices').then(devices=>{state.devices=devices;$('#nav-count').textContent=visibleDevices().length;$('#nav-count').hidden=false;}).catch(()=>{$('#nav-count').hidden=true;});
  recordSessionActivity();
  if(state.view!=='notifications')updateNoticeCount().catch(()=>{});
 } catch (error) { showLogin(); $('#login-error').textContent = error.message; }
 finally { $('#loading').hidden = true; }
}
async function loadEvents() {
 const events = await api('/api/admin/events'); const tbody = $('#events'); tbody.replaceChildren(); $('#event-empty').hidden = events.length > 0; $('#events-view .table-wrap').hidden = !events.length;
 for (const event of events) { const row = node('tr'); row.append(node('td', '', [actions[event.action] || event.action,event.server_name].filter(Boolean).join(' · ')), node('td', '', event.actor), node('td', '', new Date(event.created_at).toLocaleString('ru-RU'))); tbody.append(row); }
}
async function changeView(view,{history:historyMode='push'}={}) {
 if(!state.me)return;
 if(!['devices','servers','gateways','events','traffic','notifications'].includes(view)||(!['devices','traffic','notifications'].includes(view)&&state.me.user.role!=='admin'))view='devices';
 const url=new URL(location.href);if(view==='devices')url.searchParams.delete('view');else url.searchParams.set('view',view);
 if(url.href!==location.href)history[historyMode==='replace'?'replaceState':'pushState'](null,'',url);
 state.view = view;
 const title = { devices: 'Устройства', servers: 'Серверы', gateways:'Домашние шлюзы', events: 'Журнал изменений', traffic:'Статистика',notifications:'Уведомления' }[view];
 $('#page-title').textContent = title;
 $('#add').hidden = ['events','traffic','notifications'].includes(view); $('#add').textContent = view === 'devices' ? '＋ Добавить устройство' : view==='gateways'?'＋ Добавить шлюз':'＋ Добавить сервер';
 for (const name of ['devices', 'servers', 'gateways', 'events', 'traffic', 'notifications']) $(`#${name}-view`).hidden = name !== view;
 for(const el of $$('[data-view]')){
  const active=el.dataset.view===view;
  el.classList.toggle('active',active);
  if(active){
   el.setAttribute('aria-current','page');
   const nav=el.parentElement;
   if(nav.scrollWidth>nav.clientWidth)nav.scrollLeft=el.offsetLeft-nav.offsetLeft-(nav.clientWidth-el.offsetWidth)/2;
  }else el.removeAttribute('aria-current');
 }
 $('#page-error').hidden = true;
 state.loading=true;
 try { await ({ devices: loadDevices, servers: loadServers, gateways:loadGateways, events: loadEvents, traffic:loadTraffic,notifications:loadNotifications }[view])(); }
 catch (error) { $('#page-error').textContent = error.message; $('#page-error').hidden = false; } finally {state.loading=false;}
}
function openDialog(name) { const dialog = $(`#${name}-dialog`); $('.form-error', dialog).textContent = ''; dialog.showModal(); }
function bindForm(name, handler) {
 $(`#${name}-form`).addEventListener('submit', async event => {
  event.preventDefault(); const form = event.currentTarget; const submit = $('button[type="submit"]', form); submit.disabled = true; $('.form-error', form).textContent = '';
  try { await handler(form); } catch (error) { $('.form-error', form).textContent = error.message; } finally { submit.disabled = false; }
 });
}
$$('[data-close]').forEach(button => button.addEventListener('click', () => button.closest('dialog').close()));
$$('dialog').forEach(dialog => dialog.addEventListener('close', () => { $$('textarea, input[type="password"]', dialog).forEach(el => { el.value = ''; }); }));
$$('[data-view]').forEach(button => button.addEventListener('click', () => changeView(button.dataset.view)));
window.addEventListener('popstate',()=>changeView(new URLSearchParams(location.search).get('view')||'devices',{history:'replace'}));
$('#add').addEventListener('click', () => state.view==='servers'?openServerForm():openDialog(state.view==='gateways'?'gateway':'device'));
$('#empty-add-device').addEventListener('click', () => openDialog('device')); $('#empty-add-server').addEventListener('click', () => openServerForm());
$('#logout').addEventListener('click', async () => { try { await api('/api/logout', { method: 'POST' }); state.me = null; location.reload(); } catch (error) { notify(error.message); } });
$('#dev-login').addEventListener('click', async event => { event.currentTarget.disabled = true; try { await api('/auth/dev', { method: 'POST' }); await start(); } catch (error) { $('#login-error').textContent = error.message; } finally { $('#dev-login').disabled = false; } });
bindForm('device', async form => { await api('/api/devices', { method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(form))) }); $('#device-dialog').close(); form.reset(); resetDeviceFilters(); await loadDevices(); notify('Устройство добавлено'); });
let signatureServer;
function signatureFields(){
 const form=$('#signature-form');
 const custom=form.elements.mode.value==='custom';
 $('#signature-custom').hidden=!custom;
 form.elements.custom.disabled=!custom;
 form.elements.custom.required=custom;
}
$('#signature-form').elements.mode.addEventListener('change',signatureFields);
function openSignature(server){
 signatureServer=server;
 const form=$('#signature-form');
 form.elements.mode.value=server.signature_mode;
 form.elements.custom.value=server.signature_mode==='custom'?server.awg_signature:'';
 signatureFields();
 openDialog('signature');
}
bindForm('signature',async form=>{
 const data=Object.fromEntries(new FormData(form));
 data.revision=signatureServer.signature_revision;
 await api(`/api/admin/servers/${signatureServer.id}/signature`,{method:'PUT',body:JSON.stringify(data)});
 await loadServers();
 $('#signature-dialog').close();
 notify('Настройки AWG сохранены');
});
function updateServerKind(){
 const fields=$('#server-form').elements;
 const outbound=$('#server-kind').value==='outbound';
 const linked=editingServer?.outbound?.links>0;
 $('#server-hostname-label').textContent=outbound?'Публичный IPv4':'IP или домен для SSH';
 fields.hostname.placeholder=outbound?'192.0.2.1':'vpn.example.com';
 fields.hostname.readOnly=linked;
 fields.name.placeholder=outbound?'Выходной VPS':'Основной VPS';
 const hint=$('#server-outbound-help');
 hint.hidden=!outbound;
 hint.textContent=linked?'Чтобы сменить IP, переключите выход на подключённых VPN-серверах и дождитесь отвязки.':
  editingServer?'После смены IPv4 заново примените настройки выходного сервера.':
  'Через этот VPS другие серверы будут выходить в интернет. Для WireGuard нужен открытый UDP-порт 51820.';
}
$('#server-kind').addEventListener('change',updateServerKind);
function openServerForm(server=null,kind=serverFilter==='outbound'?'outbound':'vpn'){
 editingServer=server;
 const form=$('#server-form'), fields=form.elements;
 form.reset();
 $('#server-kind-field').hidden=!!server;
 $('#server-kind').value=server?(server.outbound?'outbound':'vpn'):kind;
 updateServerKind();
 fillServerCountries(fields.country_code,server?.country_code);
 $('#server-dialog h2').textContent=server?'Редактировать сервер':'Новый сервер';
 $('#server-pin-policy').hidden=!!server;
 fields.host_key_policy.disabled=!!server;
 $('#server-endpoint').hidden=!server?.endpoint;
 fields.endpoint.disabled=!server?.endpoint;
 fields.endpoint.required=!!server?.endpoint;
 const site=server&&state.xrayNodes?.find(n=>n.id===server.id&&n.transport==='xhttp');
 $('#server-edit-help').hidden=!server||!!site||!!server.outbound;
 $('#server-site-help').hidden=!site;
 if(site)$('#server-site-help').textContent=`Для XHTTP укажите IPv4 сервера. При смене адреса обновите A-запись домена ${site.domain}. Сам домен останется прежним.`;
 fields.ssh_port.readOnly=!!server&&(server.hardening_enabled||hardeningPending(server));
 $('#server-port-help').hidden=!fields.ssh_port.readOnly;
 if(server){
  for(const key of ['name','hostname','ssh_port','ssh_user','country_code','city','ssh_auth_method','ssh_key_id','endpoint']){
   fields[key].value=server[key]??'';
  }
 }
 updateSSHMethod();
 updateHostPolicy();
 openDialog('server');
 $('#server-dialog').scrollTop=0;
}
async function deleteServer(server){
 const warning=server.is_default?' Для выпуска новых профилей AWG потребуется выбрать другой основной сервер.':'';
 const guard=server.hardening_enabled?` Правила защиты на VPS останутся в силе. Сохраните порт SSH ${server.ssh_port}${server.hardening_source?' и разрешённый IP '+server.hardening_source:''}.`:'';
 if(!confirm(`Удалить «${server.name}» из Củ Chi? Имя и история сохранятся. Панель прекратит управление VPS. Запущенный на нём VPN и импортированные ключи могут продолжить работать.${guard}${warning}`))return;
 try{
  await api(`/api/admin/servers/${server.id}`,{method:'DELETE'});
  await loadServers();
  notify('Сервер удалён');
 }catch(error){notify(error.message);}
}
bindForm('server', async form => {
 const data=Object.fromEntries(new FormData(form));
 data.ssh_port=Number(data.ssh_port);
 if($('#server-kind').value==='outbound'){
  data.hostname=data.hostname.trim();
  const octets=data.hostname.split('.');
  if(octets.length!==4||octets.some(x=>!/^(0|[1-9]\d{0,2})$/.test(x)||Number(x)>255))throw new Error('Для выходного сервера укажите публичный IPv4.');
  if(!editingServer)data.outbound=true;
 }
 if(editingServer)data.edit_revision=editingServer.edit_revision;
 const path=editingServer?`/api/admin/servers/${editingServer.id}`:'/api/admin/servers';
 await api(path,{method:editingServer?'PUT':'POST',body:JSON.stringify(data)});
 $('#server-dialog').close();
 if(!editingServer){serverFilter=data.outbound?'outbound':'live';$('#server-search').value='';}
 await loadServers();
 notify('Сервер сохранён');
});
bindForm('delete', async () => {
 const result=await api(`/api/devices/${state.deleting}?local=true`,{method:'DELETE'});
 $('#delete-dialog').close();
 state.deleting=null;
 notify(result?.pending?'Устройство удалено. Отзыв на VPS пока не подтверждён.':'Устройство удалено');
 try{await loadDevices();}
 catch(error){$('#page-error').textContent=error.message;$('#page-error').hidden=false;}
});
function confirmProfile(device,action){
 state.profileAction={device,action};
 const issue=action==='issue';
 $('#profile-title').textContent=issue?'Выпустить профиль AWG?':'Отозвать профили AWG?';
 const text=$('#profile-description');
 text.textContent=issue?
  `«${device.name}» · ${state.vpn.server_name}. Импортируйте новый профиль в AmneziaWG. Старые ключи AWG будут поставлены на отзыв.`:
  `Отозвать все ключи AmneziaWG устройства «${device.name}»? На недоступном сервере ключи могут продолжать работать.`;
 if(state.profiles.some(p=>p.device_id===device.id && p.state==='archived'))text.textContent+=' Панель не может отозвать ключи с удалённого VPS.';
 openDialog('profile');
}
async function serverAction(id,action){try{await api(`/api/admin/servers/${id}/${action}`,{method:'POST'});await loadServers();notify(action==='default'?'Основной сервер изменён':'Задание поставлено в очередь');}catch(e){notify(e.message);}}
bindForm('deploy',async form=>{const input=Object.fromEntries(new FormData(form));input.port=Number(input.port);await api(`/api/admin/servers/${state.deploying}/deploy`,{method:'POST',body:JSON.stringify(input)});$('#deploy-dialog').close();if(serverFilter==='new')serverFilter='awg';await loadServers();notify('Деплой поставлен в очередь');});
bindForm('profile',async form=>{
 const {device,action}=state.profileAction,submit=$('button[type="submit"]',form),progress=$('#profile-progress');
 const label=submit.textContent,spinner=node('span','spinner');spinner.setAttribute('aria-hidden','true');
 submit.replaceChildren(spinner,node('span','','Отправляем…'));form.setAttribute('aria-busy','true');
 progress.hidden=false;progress.textContent=action==='issue'?'Отправляем запрос на выпуск профиля…':'Отправляем запрос на отзыв профилей…';
 try{
  await api(`/api/devices/${device.id}/${action==='issue'?'profiles':'revoke'}`,{method:'POST'});
  progress.textContent='Запрос принят. Обновляем состояние устройства…';
  // Once accepted, a failed refresh must not invite another mutation submission.
  try{await loadDevices();}catch(error){$('#page-error').textContent='Запрос принят, но не удалось обновить состояние: '+error.message;$('#page-error').hidden=false;}
  $('#profile-dialog').close();notify(action==='issue'?'Выпуск профиля запрошен':'Отзыв профилей запрошен');
 }finally{submit.textContent=label;form.removeAttribute('aria-busy');progress.hidden=true;}
});
$('#qr-dialog').addEventListener('close',()=>$('#profile-qr').removeAttribute('src'));
setInterval(async()=>{if(!state.me||state.loading||document.hidden||$('dialog[open]'))return;state.loading=true;try{if(state.view==='servers')await loadServers();if(state.view==='gateways')await loadGateways();if(state.view==='devices')await loadDevices();if(state.view==='traffic')await loadTraffic();if(['servers','devices','gateways','traffic'].includes(state.view))$('#page-error').hidden=true;}catch(e){$('#page-error').textContent=e.message;$('#page-error').hidden=false;}finally{state.loading=false;}},5000);
function updateHostPolicy(){const field=$('#server-form').elements.host_key_fingerprint;const manual=!editingServer && $('#server-form').elements.host_key_policy.value==='manual';$('#host-fingerprint-field').hidden=!manual;$('#host-fingerprint-help').hidden=!manual;field.disabled=!manual;field.required=manual;if(!manual)field.value='';}
$('#server-form').elements.host_key_policy.addEventListener('change',updateHostPolicy);
function updateSSHMethod() {
 const method=$('#server-form').elements.ssh_auth_method.value;
 const keep=editingServer?.ssh_auth_method===method && method!=='saved_key';
 $('#keep-credential').hidden=!keep;
 $$('[data-ssh-method]').forEach(label=>{const active=label.dataset.sshMethod===method;label.hidden=!active;const field=$('input,textarea,select',label);field.disabled=!active;field.required=active&&!keep;if(!active&&field.tagName!=='SELECT')field.value='';});
}
$('#server-form').elements.ssh_auth_method.addEventListener('change',updateSSHMethod);
function updateKeyImport(){const label=$('#ssh-key-import');const active=$('#ssh-key-form').elements.mode.value==='import';label.hidden=!active;const field=$('textarea',label);field.disabled=!active;field.required=active;if(!active)field.value='';}
$('#ssh-key-form').elements.mode.addEventListener('change',updateKeyImport);
$('#add-ssh-key').addEventListener('click',()=>openDialog('ssh-key'));
bindForm('ssh-key',async form=>{await api('/api/admin/ssh-keys',{method:'POST',body:JSON.stringify(Object.fromEntries(new FormData(form)))});$('#ssh-key-dialog').close();form.reset();updateKeyImport();await loadServers();notify('Ключ сохранён. Добавьте публичную часть на VPS.');});
function renderSSHKeys(){
 const signature=JSON.stringify(state.sshKeys);if(signature===renderedSSHKeys)return;renderedSSHKeys=signature;
 const select=$('#server-form').elements.ssh_key_id;const selected=select.value;select.replaceChildren();
 if(!state.sshKeys.length){const option=node('option','','Сначала добавьте SSH-ключ');option.value='';select.append(option);}
 const list=$('#ssh-keys');list.replaceChildren();
 for(const key of state.sshKeys){
  const option=node('option','',key.name);option.value=key.id;select.append(option);
  const card=node('article','server-card');card.append(node('h3','',key.name),node('p','small muted',`Хостов: ${key.server_count}`));
  const details=node('details');details.append(node('summary','','Публичный ключ для VPS'),node('code','',key.public_key),node('p','small muted',key.fingerprint));card.append(details);
  const controls=node('div','card-actions');const copy=node('button','button secondary','Копировать публичный ключ');copy.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(key.public_key+'\n');notify('Публичный ключ скопирован');}catch{details.open=true;notify('Выделите и скопируйте публичный ключ');}});controls.append(copy);
  const remove=node('button','button secondary','Удалить ключ');remove.disabled=key.server_count>0;remove.addEventListener('click',async()=>{if(!confirm(`Удалить ключ «${key.name}» из Củ Chi? Его публичная часть на VPS останется.`))return;try{await api(`/api/admin/ssh-keys/${key.id}`,{method:'DELETE'});await loadServers();notify('Ключ удалён');}catch(e){notify(e.message);}});controls.append(remove);card.append(controls);list.append(card);
 }
 if(state.sshKeys.some(k=>k.id===selected))select.value=selected;
}
// Startup runs after monitoring.js has registered the additional views.
