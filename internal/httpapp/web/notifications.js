'use strict';
const noticeText={
 host_offline:'Три проверки подряд не прошли. Проверьте подключение по SSH и состояние контейнеров.',
 host_recovered:'Две проверки сервера подряд прошли успешно.',
 awg_profile_update:'В разделе «Устройства» скачайте новый .conf или откройте QR и замените профиль в приложении. Для домашнего шлюза примените профиль на VM.',
 xray_available:'Обновите подписку Xray в приложении или выпустите её в разделе «Устройства».',
 outage:'Несколько проверок VPN подряд не прошли. Подробности в карточке сервера.',
 management:'Не удаётся проверить сервер по SSH. Работа самого VPN не подтверждена и не опровергнута.',
 recovery:'Проверка туннеля, DNS и HTTPS снова проходит успешно.',
 reminder:'Доступен новый основной сервер. Перевыпустите профили устройств и импортируйте их в AmneziaWG.',
 test:'Тестовое уведомление Củ Chi.',
 job_failed:'Изменение VPN не удалось применить после повторных попыток. Проверьте задания сервера или домашнего шлюза.'};
const noticeTitles={
 host_offline:'Проверка сервера не проходит',
 host_recovered:'Сервер снова отвечает',
 awg_profile_update:'Обновите профиль AmneziaWG',xray_available:'Доступен новый Xray-сервер',outage:'Проблема с VPN',management:'Сервер не удаётся проверить',recovery:'VPN восстановлен',reminder:'Пора обновить профили',test:'Проверка уведомлений',job_failed:'Ошибка применения'};
const hostMessages={
 host_key_mismatch:['Изменился ключ SSH','Сверьте отпечаток ключа хоста в консоли провайдера.'],
 credentials_unavailable:['Данные для входа по SSH недоступны','Проверьте настройки доступа к серверу.'],
 net_ssh_only:['Сайт отвечает, проверка SSH не прошла','С NAS удалось открыть сайт VPS по HTTPS. Проверьте доступ к порту SSH и журнал входов.'],
 net_dns:['Не удалось подтвердить адрес VPS','Сверьте записи A и AAAA с адресами VPS и проверьте DNS на NAS.'],
 net_network:['Сбой подключения с NAS','Не прошла и проверка контрольного сайта. Проверьте сеть и DNS на NAS.'],
 net_unreachable:['Не прошли проверки SSH и HTTPS','С NAS открылся контрольный сайт. Проверьте состояние VPS в консоли провайдера.'],
 net_site:['Сайт VPS не прошёл проверку HTTPS','В истории проверок сервера посмотрите, на каком этапе прервался запрос с NAS.'],
 net_server:['Ошибка проверки VPS','Подробности о состоянии сервера и контейнеров есть в истории проверок.'],
 net_unknown:['Причина сбоя пока неизвестна','Сравните результаты последних проверок с NAS в истории сервера.']
};
let pushRegistration=null,pushPublicKey='',reminderRequestID='';
function healthLabel(id){
 const h=(state.health||[]).find(h=>h.server_id===id);if(!h)return 'Проверок туннеля ещё нет';
 if(h.maintenance_until&&new Date(h.maintenance_until)>new Date())return `Обслуживание до ${dateLabel(h.maintenance_until)}`;
 if(!h.checked_at)return 'Проверок туннеля ещё нет';
 if(Date.now()-new Date(h.checked_at).getTime()>900000)return 'Нет свежей проверки туннеля';
 const when=` · ${dateLabel(h.checked_at)}`;
 if(h.incident_id){if(h.result==='ok')return 'Проверка прошла, ждём повторного подтверждения'+when;return (h.incident_kind==='data'?'Есть проблема с VPN':'Нет доступа к управлению сервером')+when;}
 if(h.result==='ok')return 'Туннель, DNS и HTTPS работают'+when;
 if(h.result==='data')return 'Проверка VPN не прошла, перепроверяем'+when;
 return 'Не удалось проверить туннель'+when;
}
function maintenanceButton(server){
 const h=(state.health||[]).find(h=>h.server_id===server.id),active=h?.maintenance_until&&new Date(h.maintenance_until)>new Date();
 const b=node('button','button secondary',active?'Завершить обслуживание':'Обслуживание на час');
 b.addEventListener('click',async()=>{b.disabled=true;try{await api(`/api/admin/servers/${server.id}/maintenance`,{method:'POST',body:JSON.stringify({minutes:active?0:60})});await loadServers();}catch(e){notify(e.message);b.disabled=false;}});return b;
}
async function updateNoticeCount(){
 const {count}=await api('/api/notifications/unread-count');
 $('#notice-count').textContent=count||'';
 $('#notice-count').hidden=count===0;
 $('#read-all-notices').hidden=count===0;
}
$('#read-all-notices').addEventListener('click',async event=>{
 const button=event.currentTarget;
 button.disabled=true;
 try{
  await api('/api/notifications/read-all',{method:'POST'});
  await loadNotifications();
 }catch(error){notify(error.message);}
 finally{button.disabled=false;}
});
const jobMessages={
 host_key_mismatch:['Изменился SSH-ключ хоста','Подключение остановлено. Сверьте отпечаток через консоль провайдера.'],
 migration_cleanup:['Ожидается отзыв старых ключей','Старый VPS не подтвердил отзыв. Новый профиль можно использовать.'],
 check:['Не удалось проверить SSH','Проверьте доступность VPS и настройки подключения.'],
 deploy:['Не удалось развернуть AWG','Подробности в карточке сервера.'],
 outbound:['Не удалось настроить выходной сервер','Проверьте доступ по SSH и состояние WireGuard в карточке сервера.'],
 gateway:['Ошибка задания шлюза','Проверьте состояние VM и выбранного сервера.'],
 sync:['Ошибка синхронизации AWG','Сервер не подтвердил изменения конфигурации. Проверьте задание и состояние профилей.']
};
function noticeMessage(n){
 if(n.kind==='job_failed')return jobMessages[n.gateway_id?'gateway':n.operation];
 if(n.kind==='host_offline')return hostMessages[n.operation];
 if(!adminView())return;
 if(['outbound_awg','outbound_xray','outbound_xray_check'].includes(n.operation)){
  const service=n.operation==='outbound_awg'?'AmneziaWG':'Xray';
  if(n.kind==='warp_recovered'||n.kind==='recovery')return [service+' · Выход через свой сервер восстановлен','Проверка маршрута прошла успешно.'];
  if(n.operation==='outbound_xray_check'||n.kind==='management')return [service+' · Не удалось проверить выход','Проверьте доступ к VPS по SSH и настройки выхода.'];
  return [service+' · Выход через свой сервер не подтверждён','Проверьте доступность выходного сервера и соединение между VPS.'];
 }
 if(n.kind==='warp_reconnect_failed'||n.kind==='warp_offline'&&n.operation==='warp_xhttp_failed'||n.kind==='outage'&&n.operation==='warp_awg_failed'){
  const service=n.operation?.startsWith('warp_awg')?'AmneziaWG':'Xray';
  return [service+' · Попытка восстановления WARP не удалась','Выход через WARP пока не подтверждён. Результаты проверок и статус автоповторов — в карточке сервера.'];
 }
 if(n.kind==='warp_offline'){
  if(n.operation==='warp_xhttp_off')return ['Xray · Запрос прошёл без WARP','По ответу Cloudflare контрольный запрос XHTTP прошёл без WARP. Проверьте режим выхода на сервере.'];
  if(n.operation==='warp_xhttp_partial')return ['Xray · Через WARP доступны не все сайты','Cloudflare подтверждает WARP, но большинство внешних проверок не прошли.'];
  if(n.operation==='warp_xhttp_check')return ['Xray · Не удалось проверить WARP','Проверка не завершилась. Проверьте доступ к VPS и настройки Xray.'];
  return ['Xray · Выход через WARP не подтверждён','Несколько проверок подряд не прошли. Подробности в карточке сервера.'];
 }
 if(n.kind==='outage'&&n.operation==='warp_awg')return ['AmneziaWG · Проверка VPN с WARP не прошла','Не удалось подтвердить работу туннеля и выход через WARP. Проверьте сервер.'];
 if(n.kind==='warp_recovered'||n.kind==='recovery'&&['warp_awg','warp_awg_failed'].includes(n.operation)){
  const service=n.kind==='warp_recovered'?'Xray':'AmneziaWG';
  return [service+' · Выход через WARP подтверждён','Две проверки подряд прошли успешно.'];
 }
}
const adminNoticeKinds=new Set(['management','job_failed','host_offline','host_recovered','outage','recovery','warp_offline','warp_recovered','warp_reconnect_failed']);
function noticeServer(n){
 return adminView()&&n.server_id&&adminNoticeKinds.has(n.kind);
}
async function openNotice(n){
 if(n.gateway_id)return changeView('gateways');
 if(!noticeServer(n))return changeView('devices');
 serverFilter='live';
 $('#server-search').value='';
 await changeView('servers');
 if(!n.server_id||state.view!=='servers'||!adminView())return;
 const server=state.servers.find(s=>s.id===n.server_id);
 if(!server)return;
 if(server.deleted_at){serverFilter='archive';renderServers();}
 const card=[...$('#servers').children].find(c=>c.dataset.key===server.id);
 if(!card)return;
 const routeIssue=n.kind==='warp_reconnect_failed'||['warp_offline','outage','management'].includes(n.kind)&&/^(warp|outbound)_/.test(n.operation);
 if(!server.deleted_at&&(n.kind==='job_failed'||routeIssue))$('.server-settings',card).open=true;
 card.tabIndex=-1;
 card.focus({preventScroll:true});
 card.scrollIntoView({block:'start'});
}
function noticeCard(n){
 const card=node('article',`server-card notice-card ${n.read_at?'':'unread'}`);
 const top=node('div','card-top');
 const message=noticeMessage(n);
 const severity={critical:'Критично',warning:'Внимание',info:'Информация'};
 top.append(node('h2','',message?.[0]||noticeTitles[n.kind]||'Уведомление'),node('span',`badge ${n.severity==='critical'?'critical':''}`,severity[n.severity]));
 const meta=[n.server_name,n.actor_names?'Запросили · '+n.actor_names:'',dateLabel(n.created_at)].filter(Boolean);
 card.append(top,node('p','',message?.[1]||noticeText[n.kind]||''),node('p','small muted',meta.join(' · ')));
 const controls=node('div','card-actions');
 const target=n.gateway_id?'К шлюзам':noticeServer(n)?'К серверу':'К устройствам';
 controls.append(actionButton(target,()=>openNotice(n)));
 if(!n.read_at)controls.append(actionButton('Прочитано',async()=>{
  await api(`/api/notifications/${n.id}/read`,{method:'POST'});
  await loadNotifications();
 }));
 card.append(controls);
 return card;
}
const pushFields=['outages','recovery','reminders','operations'];
const canSetPushField=key=>key==='reminders'||adminView();
async function loadNotifications(){
 const form=$('#push-preferences'),save=$('button[type=submit]',form);
 save.disabled=true;
 const [items]=await Promise.all([api('/api/notifications'),updateNoticeCount()]);
 const box=$('#notifications');box.replaceChildren();
 for(const n of items)if(adminView()||!adminNoticeKinds.has(n.kind))box.append(noticeCard(n));
 if(!box.childElementCount)box.append(node('div','empty-state','Уведомлений пока нет'));
 const config=await api('/api/push');pushPublicKey=config.public_key;
 for(const key of pushFields){
  const field=form.elements[key];
  field.disabled=!canSetPushField(key);
  field.checked=!field.disabled&&config.preferences?.[key]===true;
 }
 save.disabled=false;
 await showPushState();
}
async function getPushRegistration(){if(!('serviceWorker'in navigator)||!('PushManager'in window))return null;if(!pushRegistration)pushRegistration=await navigator.serviceWorker.register('/sw.js',{scope:'/'});return navigator.serviceWorker.ready;}
async function showPushState(){
 const supported='serviceWorker'in navigator&&'PushManager'in window&&'Notification'in window;
 const enabled=$('#enable-push'),disabled=$('#disable-push'),test=$('#test-push');
 enabled.disabled=!supported;disabled.hidden=true;test.hidden=true;
 if(!supported){$('#push-status').textContent='Этот браузер не поддерживает Web Push. На iPhone добавьте Củ Chi на экран «Домой» и откройте оттуда. История уведомлений доступна здесь.';return;}
 const reg=await getPushRegistration(),sub=await reg.pushManager.getSubscription();
 enabled.hidden=!!sub;disabled.hidden=!sub;test.hidden=!sub;
 $('#push-status').textContent=sub?'Подписка есть в этом браузере. Сохраните её кнопкой «Подключить заново», если восстанавливали базу.':Notification.permission==='denied'?'Уведомления запрещены в настройках браузера. Измените разрешение для этого сайта, затем подключите снова.':'Уведомления отключены. Подключите их отдельно на каждом телефоне или компьютере.';
 $('#renew-push').hidden=!sub;
 await refreshPushDelivery();
}
async function refreshPushDelivery(){
 const reg=await getPushRegistration(),sub=await reg?.pushManager.getSubscription();if(!sub){$('#push-test-status').textContent='';return;}
 const result=await api('/api/push/status',{method:'POST',body:JSON.stringify({endpoint:sub.endpoint})});
 $('#test-push').disabled=!result.registered;
 if(!result.registered){$('#push-test-status').textContent='Подписки нет на сервере или она истекла. Нажмите «Подключить заново».';return;}
 const labels={pending:'Тест в очереди',sending:'Отправляем тест',accepted:'Push-сервис принял тест. Это не подтверждает показ на устройстве.',failed:'Push-сервис не принял тест. Проверьте подписку и сеть NAS.',skipped:'Тест пропущен: истёк, прочитан или больше не актуален.',expired:'Время отправки теста истекло. Повторите проверку.'};
 $('#push-test-status').textContent=result.status?`${labels[result.status]||result.status} · ${dateLabel(result.at)}`:'Тест ещё не отправлялся.';
}
setInterval(()=>{if(state.me&&state.view==='notifications'&&!document.hidden)refreshPushDelivery().catch(()=>{});},5000);
function applicationKey(v){const raw=atob(v.replace(/-/g,'+').replace(/_/g,'/'));return Uint8Array.from(raw,c=>c.charCodeAt(0));}
async function enablePush(){
 // Permission must be requested directly from this click, before network awaits (iOS).
 const permission=await Notification.requestPermission();if(permission!=='granted'){await showPushState();return;}
 const reg=await getPushRegistration();let sub=await reg.pushManager.getSubscription();
 if(!sub)sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:applicationKey(pushPublicKey)});
 try{await api('/api/push/subscription',{method:'POST',body:JSON.stringify(sub.toJSON())});}catch(e){throw new Error(e.message+' Если браузер подключён к другому аккаунту, отключите его там.');}
 await showPushState();notify('Подписка сохранена. Можно отправить тест.');
}
async function disablePush(){const reg=await getPushRegistration(),sub=await reg?.pushManager.getSubscription();if(sub){await api('/api/push/subscription',{method:'DELETE',body:JSON.stringify({endpoint:sub.endpoint})});await sub.unsubscribe();}await showPushState();}
for(const id of ['enable-push','renew-push'])$('#'+id).addEventListener('click',()=>enablePush().catch(e=>notify(e.message)));
$('#disable-push').addEventListener('click',()=>disablePush().catch(e=>notify(e.message)));
$('#test-push').addEventListener('click',async()=>{try{const reg=await getPushRegistration(),sub=await reg?.pushManager.getSubscription();if(!sub)throw new Error('Сначала подключите этот браузер');await api('/api/push/test',{method:'POST',body:JSON.stringify({endpoint:sub.endpoint})});notify('Тест запрошен. Повторные нажатия в течение минуты объединяются.');await loadNotifications();}catch(e){notify(e.message);}});
$('#push-preferences').addEventListener('submit',async e=>{
 e.preventDefault();
 const prefs={};
 for(const key of pushFields)if(canSetPushField(key))prefs[key]=e.target.elements[key].checked;
 try{
  await api('/api/push/preferences',{method:'PUT',body:JSON.stringify(prefs)});
  notify('Настройки уведомлений сохранены');
 }catch(err){notify(err.message);}
});
$('#preview-reminders').addEventListener('click',async()=>{try{const users=await api('/api/admin/reminders');reminderRequestID=crypto.randomUUID();$('#reminder-audience').textContent=users.length?users.map(u=>u.username).join(', '):'Все действующие профили используют основной сервер.';$('#send-reminders').hidden=!users.length;$('#send-reminders').textContent=`Напомнить пользователям (${users.length})`;}catch(e){notify(e.message);}});
$('#send-reminders').addEventListener('click',async()=>{const b=$('#send-reminders');if(!reminderRequestID)return;b.disabled=true;$('#preview-reminders').disabled=true;try{const result=await api('/api/admin/reminders',{method:'POST',body:JSON.stringify({request_id:reminderRequestID})});reminderRequestID='';notify(`Создано напоминаний: ${result.created}.`);b.hidden=true;await loadNotifications();}catch(e){notify(e.message);}finally{b.disabled=false;$('#preview-reminders').disabled=false;}});
setInterval(()=>{if(state.me&&!document.hidden)updateNoticeCount().catch(()=>{});},60000);
loadCountries().catch(()=>{}).finally(()=>start());
