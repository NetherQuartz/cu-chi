'use strict';
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = { me: null, view: 'devices', devices: [], servers: [], deleting: null, profiles: [], vpn: {}, jobs: [], sshKeys: [], deploying: null, profileAction: null, loading: false };
const platforms = { ios: 'iOS / iPadOS', android: 'Android', windows: 'Windows', macos: 'macOS', linux: 'Linux', gateway: 'Домашний шлюз' };
const actions = { 'server.egress_warp_queued':'Запрошен выход через WARP', 'server.egress_direct_queued':'Запрошен прямой выход', 'notifications.reminded':'Отправлены напоминания', 'server.maintenance_changed':'Режим обслуживания изменён', 'server.location_changed':'Местоположение изменено', 'ssh_key.created':'SSH-ключ сохранён', 'ssh_key.deleted':'SSH-ключ удалён', 'profile.issued':'Профиль запрошен', 'profile.revocation_requested':'Запрошен отзыв профилей', 'server.check_queued':'Запрошена проверка SSH', 'server.deploy_queued':'Запрошен деплой', 'server.default_changed':'Основной сервер изменён', 'device.created': 'Устройство добавлено', 'device.deleted': 'Устройство удалено', 'server.registered': 'Сервер зарегистрирован' };
let toastTimer, renderedSSHKeys, editingServer;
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
  $('#devices-mine').checked = true;
  await changeView(new URLSearchParams(location.search).get('view')||'devices',{history:'replace'});
  if(state.view!=='devices')api('/api/devices').then(devices=>{state.devices=devices;$('#nav-count').textContent=visibleDevices().length;$('#nav-count').hidden=false;}).catch(()=>{$('#nav-count').hidden=true;});
  recordSessionActivity();
  if(state.view!=='notifications')updateNoticeCount().catch(()=>{});
 } catch (error) { showLogin(); $('#login-error').textContent = error.message; }
 finally { $('#loading').hidden = true; }
}
async function loadDevices() {
 [state.devices,state.profiles,state.vpn,state.services,state.health,state.xray] = await Promise.all([api('/api/devices'),api('/api/profiles'),api('/api/vpn'),api('/api/services'),api('/api/health'),api('/api/xray')]);
 renderDevices();
}
function visibleDevices(){
 if(state.me.user.role==='admin' && $('#devices-mine').checked)return state.devices.filter(d=>d.user_id===state.me.user.id);
 return state.devices;
}
$('#devices-mine').addEventListener('change',renderDevices);
function renderDevices(){
 $('#devices-mine').disabled=false;
 const devices=visibleDevices();
 const showAll=state.me.user.role==='admin' && !$('#devices-mine').checked;
 $('#device-list-title').textContent=showAll?'Все устройства':'Ваши устройства';
 $('.stat small').textContent=showAll?'У всех пользователей':'В вашем кабинете';
 const expandedCleanup=new Set($$('#devices .profile-cleanup[open]').map(el=>el.dataset.deviceId));
 const container = $('#devices'); container.replaceChildren();
 $('#device-empty').hidden = devices.length > 0;
 $('#device-count').textContent = devices.length; $('#nav-count').textContent = devices.length; $('#nav-count').hidden=false;
 $('#platform-count').textContent = new Set(devices.map(d => d.platform)).size;
 $('#device-summary').textContent = `${devices.length} всего`;
 for (const device of devices) {
  const card = node('article', 'device-card'); const top = node('div', 'card-top');
  const icon = node('span', 'platform-icon'); icon.setAttribute('aria-hidden', 'true'); icon.append(node('span', `os-logo os-${Object.hasOwn(platforms,device.platform)?device.platform:'gateway'}`));
  const remove = node('button', 'icon-button', '×'); remove.setAttribute('aria-label', `Удалить ${device.name}`);
  remove.addEventListener('click', () => { state.deleting = device.id; $('#delete-description').textContent = `Запись «${device.name}» будет удалена. Сначала отзовите выпущенные профили и дождитесь подтверждения всех серверов.`; openDialog('delete'); });
  top.append(icon, remove); card.append(top, node('h3', '', device.name), node('p', 'platform', platforms[device.platform]));
  const profiles = state.profiles.filter(p => p.device_id === device.id);
  const current = profiles.find(p => p.desired);
  const applying=current?.state==='pending'&&!current.needs_attention;
  const meta = node('div', 'device-meta'); meta.append(node('span', '', device.owner), node('span', 'badge', current ? (current.state==='archived'?'Нужен новый профиль':current.needs_attention?'Требуется внимание':current.state === 'ready' ? (current.update_required?'Обновите профиль':'Профиль готов') : 'Применяется на сервере') : 'Профиль не выпущен')); card.append(meta);
  if(applying){const progress=node('div','profile-progress');progress.setAttribute('role','status');const spinner=node('span','spinner');spinner.setAttribute('aria-hidden','true');const text=node('div');text.append(node('strong','','Готовим профиль…'),node('p','small muted','Применяем настройки на сервере. Скачивание и QR появятся автоматически.'));progress.append(spinner,text);card.append(progress);}
  if (current?.needs_attention) card.append(node('p','form-error','Не удалось применить изменения. Администратору нужно проверить сервер.'));
  if (current) {card.append(node('p', 'small muted', `${current.server_name} · версия ${current.revision}`));const service=state.services.find(s=>s.id===current.server_id);if(service){card.append(locationLabel(service),node('p','small muted',serviceStatus(service)));}if(current.state==='ready' && (!current.update_required || current.server_id!==state.vpn.server_id))card.append(node('p','small muted',current.server_id!==state.vpn.server_id?'Доступен новый основной сервер — перевыпустите профиль':'Профиль для текущего сервера'));}
  const historical=profiles.filter(p=>p!==current && ['archived','revoked'].includes(p.state));
  if(historical.length){
   const history=node('details','profile-cleanup');
   history.dataset.deviceId=device.id+'-history';
   history.open=expandedCleanup.has(history.dataset.deviceId);
   history.append(node('summary','','Прежние профили'));
   for(const p of historical)history.append(node('p','small muted',`${p.server_name} · версия ${p.revision}`));
   card.append(history);
  }
  const revoking=profiles.filter(p=>p.state==='revoking');
  if(revoking.length){const details=node('details','profile-cleanup');details.dataset.deviceId=device.id;details.open=expandedCleanup.has(device.id);details.append(node('summary','','Старые ключи: ожидается подтверждение отзыва'),node('p','small muted',`Серверы: ${[...new Set(revoking.map(p=>p.server_name))].join(', ')}. Пока сервер не подтвердит удаление, старые ключи считаются неотозванными.`));if(current?.state==='ready')details.append(node('p','small muted','Новый профиль готов: его можно скачать и импортировать, не дожидаясь отзыва старого.'));card.append(details);}
  const controls = node('div','card-actions');
  if (current?.state === 'ready') {
   if(current.update_required){
    if(device.platform==='gateway'){
     card.append(node('p','small','Настройки AWG обновились. Примените профиль на VM в разделе «Шлюзы».'));
    }else{
     card.append(node('p','small',`Настройки AWG обновились (редакция ${current.signature_revision}). Скачайте .conf или откройте QR, замените профиль в приложении и подтвердите импорт.`));
     const confirmImport=node('button','button secondary','Я обновил профиль');
     confirmImport.addEventListener('click',async()=>{
      try{
       await api(`/api/profiles/${current.id}/confirm-import`,{method:'POST',body:JSON.stringify({revision:current.signature_revision})});
       await loadDevices();
      }catch(error){notify(error.message);}
     });
     controls.append(confirmImport);
    }
   }
   const download=node('a','button secondary','Скачать .conf'); download.href=`/api/profiles/${current.id}/download`; controls.append(download);
   const qr=node('button','button secondary','QR'); qr.addEventListener('click',()=>{ $('#profile-qr').src=`/api/profiles/${current.id}/qr`; $('#qr-dialog').showModal(); }); controls.append(qr);
  }
  const issue=node('button','button secondary',applying?'Подготовка профиля…':current?'Перевыпустить AWG':'Выпустить AWG'); issue.disabled=!state.vpn.available || current?.state==='pending';
  issue.addEventListener('click',()=>confirmProfile(device,'issue')); controls.append(issue);
  if (profiles.some(p=>p.desired || p.state==='revoking')) { const revoke=node('button','button secondary','Отозвать'); revoke.addEventListener('click',()=>confirmProfile(device,'revoke')); controls.append(revoke); }
  if (!state.vpn.available) card.append(node('p','small muted','Администратор должен выбрать готовый основной сервер.'));
  const stats=node('button','button secondary','Статистика');stats.addEventListener('click',()=>openDeviceTraffic(device.id));controls.append(stats);card.append(controls);if(device.platform!=='gateway')renderXrayDevice(card,device); container.append(card);
 }
}
async function loadServers() {
 [state.servers,state.jobs,state.sshKeys,state.monitors,state.health,state.xrayNodes] = await Promise.all([api('/api/admin/servers'),api('/api/admin/jobs'),api('/api/admin/ssh-keys'),api('/api/admin/monitoring'),api('/api/health'),api('/api/admin/xray')]); renderSSHKeys(); const container = $('#servers'); container.replaceChildren(); $('#server-empty').hidden = state.servers.length > 0;
 for (const server of state.servers) {
  const card=node('article','server-card'); const top=node('div','card-top');
  if(server.deleted_at){
   card.append(node('h3','',server.name),node('p','small muted',`Удалён из панели ${dateLabel(server.deleted_at)}`));
   if(state.monitors.some(m=>m.server_id===server.id && m.latest)){
    const details=node('details');
    details.append(node('summary','','Последние измерения'),serverMonitoring(server));
    card.append(details);
   }
   container.append(card);
   continue;
  }
  const names={new:'Не развёрнут',checked:'SSH проверен',deploying:'Разворачивается',ready:'Развёрнут'};
  const xrayOnly=!server.endpoint&&state.xrayNodes.find(n=>n.id===server.id);
  const status=xrayOnly?(xrayOnly.error?'Ошибка Xray':xrayOnly.applied===xrayOnly.revision?'Xray готов':'Настройка Xray'):names[server.vpn_state]||server.vpn_state;
  top.append(node('h3','',server.name),node('span','badge',server.is_default?'Основной сервер':status));
  card.append(top,node('p','server-address',`${server.ssh_user}@${server.hostname}:${server.ssh_port}`));
  card.append(node('p','small muted',server.ssh_auth_method==='password'?'Вход по паролю':server.ssh_auth_method==='saved_key'?`SSH-ключ: ${state.sshKeys.find(k=>k.id===server.ssh_key_id)?.name||'Сохранённый'}`:'Отдельный SSH-ключ'));
  card.append(node('p','small muted',server.host_key_policy==='tofu'?'Ключ хоста запомнен при первом подключении':'Ключ хоста указан вручную'));
  const hostKey=node('details');hostKey.append(node('summary','','Отпечаток SSH-хоста'),node('code','',server.host_key_fingerprint));card.append(hostKey);
  if(server.endpoint) card.append(node('p','small muted',`${server.endpoint}:${server.vpn_port}/udp · AmneziaWG 3.1`));
  const job=state.jobs.find(j=>j.server_id===server.id);
  const cleanupPending=server.migration_cleanup&&job?.kind==='sync'&&['SSH connection failed','SSH operation timed out or cancelled'].includes(server.vpn_error);
  const busy=state.jobs.some(j=>j.server_id===server.id&&['queued','running'].includes(j.status));
  if(job) {const labels={queued:'В очереди',running:'Выполняется',succeeded:'Выполнено',failed:cleanupPending?'Отзыв на старом сервере отложен':'Ошибка'};card.append(node('p','small muted',`${labels[job.status]} · попытка ${job.attempts}`));}
  if(server.vpn_error){
   if(cleanupPending){const details=node('details','profile-cleanup');details.append(node('summary','','Старый сервер: отзыв ключей пока не подтверждён'),node('p','small muted','Это не препятствует выпуску профилей на новом основном сервере. Старые ключи пока считаются неотозванными.'),node('p','small muted',server.vpn_error));card.append(details);}
   else card.append(node('p','form-error',egressError(server.vpn_error)));
  }
  renderHardening(card,server,busy);
  renderXrayServer(card,server);
  card.append(egressControl(server,busy));
  const controls=node('div','card-actions');
  const check=node('button','button secondary','Проверить SSH');check.disabled=busy;check.addEventListener('click',()=>serverAction(server.id,'check'));controls.append(check);
  const deploy=node('button','button secondary',server.vpn_state==='ready'?'Повторить применение':xrayOnly?'Развернуть AWG':'Развернуть');
  deploy.disabled=busy||hardeningPending(server)||(server.hardening_enabled&&!server.endpoint);
  deploy.addEventListener('click',()=>{
   state.deploying=server.id;const form=$('#deploy-form');form.elements.endpoint.value=server.endpoint||server.hostname;form.elements.port.value=server.vpn_port||51820;form.elements.endpoint.readOnly=!!server.endpoint;form.elements.port.readOnly=!!server.endpoint;openDialog('deploy');
  });controls.append(deploy);
  if(server.vpn_state==='ready'&&!server.is_default){const main=node('button','button primary','Сделать основным');main.addEventListener('click',()=>serverAction(server.id,'default'));controls.append(main);}
  const edit=node('button','button secondary','Редактировать');
  edit.addEventListener('click',()=>openServerForm(server));
  const remove=node('button','button secondary','Удалить сервер');
  remove.addEventListener('click',()=>deleteServer(server));
  edit.disabled=remove.disabled=hardeningPending(server);
  const signature=node('button','button secondary','Маскировка AWG');
  signature.addEventListener('click',()=>openSignature(server));
  controls.append(edit,signature,maintenanceButton(server),remove);card.append(locationLabel(server),node('p','small',healthLabel(server.id)),node('p','small muted','Проверка с VPS: туннель, DNS и HTTPS. Доступ из сети устройства не проверяется.'),controls,serverMonitoring(server));container.append(card);
 }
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
 $('#page-title').textContent = title; $('#breadcrumb').textContent = `Личный кабинет / ${title}`;
 $('#page-eyebrow').textContent = view === 'devices' ? 'ЛИЧНЫЙ КАБИНЕТ' : 'УПРАВЛЕНИЕ';
 $('#page-description').textContent = { devices: 'Отдельная запись для каждого подключения.', servers: 'Ваши VPS и параметры доступа.', gateways:'Подключение Keenetic к AmneziaWG через локальную VM.', events: 'Последние 100 изменений в Củ Chi.', traffic:'Трафик и недавние соединения ваших устройств.',notifications:'Состояние VPN и напоминания о профилях.' }[view];
 $('#add').hidden = ['events','traffic','notifications'].includes(view); $('#add').textContent = view === 'devices' ? '＋ Добавить устройство' : view==='gateways'?'＋ Добавить шлюз':'＋ Добавить сервер';
 for (const name of ['devices', 'servers', 'gateways', 'events', 'traffic', 'notifications']) $(`#${name}-view`).hidden = name !== view;
 $$('[data-view]').forEach(el => el.classList.toggle('active', el.dataset.view === view));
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
bindForm('device', async form => { await api('/api/devices', { method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(form))) }); $('#device-dialog').close(); form.reset(); await loadDevices(); notify('Устройство добавлено'); });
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
function openServerForm(server=null){
 editingServer=server;
 const form=$('#server-form'), fields=form.elements;
 form.reset();
 $('#server-dialog h2').textContent=server?'Редактировать сервер':'Новый сервер';
 $('#server-pin-policy').hidden=!!server;
 fields.host_key_policy.disabled=!!server;
 $('#server-endpoint').hidden=!server?.endpoint;
 fields.endpoint.disabled=!server?.endpoint;
 fields.endpoint.required=!!server?.endpoint;
 $('#server-edit-help').hidden=!server;
 const site=server&&state.xrayNodes?.find(n=>n.id===server.id&&n.transport==='xhttp');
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
 if(editingServer)data.edit_revision=editingServer.edit_revision;
 const path=editingServer?`/api/admin/servers/${editingServer.id}`:'/api/admin/servers';
 await api(path,{method:editingServer?'PUT':'POST',body:JSON.stringify(data)});
 $('#server-dialog').close();
 await loadServers();
 notify('Сервер сохранён');
});
bindForm('delete', async () => { await api(`/api/devices/${state.deleting}`, { method: 'DELETE' }); $('#delete-dialog').close(); state.deleting = null; await loadDevices(); notify('Устройство удалено'); });
function confirmProfile(device,action){
 state.profileAction={device,action}; $('#profile-title').textContent=action==='issue'?'Выпустить новый профиль?':'Отозвать профили?';
 $('#profile-description').textContent=action==='issue'?`Устройство «${device.name}», сервер «${state.vpn.server_name}». Старые ключи будут отозваны. После завершения импортируйте новый профиль в AmneziaWG; одно устройство — один профиль.`:`Ключи устройства «${device.name}» будут удалены со всех серверов. Недоступные серверы останутся в ожидании отзыва.`;
 if(state.profiles.some(p=>p.device_id===device.id && p.state==='archived')){
  $('#profile-description').textContent=action==='issue'?`Устройство «${device.name}», новый профиль на сервере «${state.vpn.server_name}». После выпуска импортируйте его в AmneziaWG.`:`Отозвать профили устройства «${device.name}» на управляемых серверах?`;
  $('#profile-description').textContent+=' На удалённом из панели VPS старые ключи могут продолжать работать.';
 }
 openDialog('profile');
}
async function serverAction(id,action){try{await api(`/api/admin/servers/${id}/${action}`,{method:'POST'});await loadServers();notify(action==='default'?'Основной сервер изменён':'Задание поставлено в очередь');}catch(e){notify(e.message);}}
bindForm('deploy',async form=>{const input=Object.fromEntries(new FormData(form));input.port=Number(input.port);await api(`/api/admin/servers/${state.deploying}/deploy`,{method:'POST',body:JSON.stringify(input)});$('#deploy-dialog').close();await loadServers();notify('Деплой поставлен в очередь');});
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
setInterval(async()=>{if(!state.me||state.loading||document.hidden||$('dialog[open]')||$('#servers details[open]'))return;state.loading=true;try{if(state.view==='servers')await loadServers();if(state.view==='gateways')await loadGateways();if(state.view==='devices')await loadDevices();if(state.view==='traffic')await loadTraffic();}catch(e){$('#page-error').textContent=e.message;$('#page-error').hidden=false;}finally{state.loading=false;}},5000);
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
