'use strict';
const xrayErrors={
 docker_unavailable:'SSH отвечает, но Docker недоступен. Проверьте нагрузку VPS и службу Docker.',
 xhttp_busy:'Не удалось занять блокировку Xray. Возможно, на VPS ещё идёт предыдущее обновление.',
 'SSH operation timed out or cancelled':'Команда на VPS не завершилась вовремя или была отменена.',
 xhttp_dns_mismatch:'Проверьте DNS. Нужна одна запись A с IPv4 этого VPS, без проксирования и без AAAA.',
 xhttp_tls_failed:'Не удалось получить или проверить сертификат. Проверьте DNS и доступность TCP/443.',
 xhttp_port_busy:'На VPS занят TCP-порт 443. Освободите его перед установкой.',
 xhttp_proxy_failed:'Не удалось подключиться к Xray через HTTPS. Проверьте настройки сайта на VPS.',
 xhttp_site_failed:'Сайт не ответил на проверку по HTTPS.',
 xhttp_runtime_failed:'Не удалось запустить Xray на VPS.',
 xhttp_rollback_failed:'Не удалось вернуть предыдущую конфигурацию. Проверьте сервер через консоль провайдера.'
};
function renderXrayServer(card,server,controls,tools,busy){
 const n=xrayNode(server);
 if(!n){
  const deploy=actionButton('Развернуть Xray',()=>openXraySetup(server));
  deploy.disabled=busy||hardeningPending(server)||server.hardening_enabled;
  controls.append(deploy);
  return;
 }
 const site=n.transport==='xhttp',ready=!n.error&&n.applied===n.revision&&n.applied>0;
 const path=`/api/admin/servers/${server.id}`;
 const line=node('p','protocol-target small muted');
 line.append(node('span','',site?'VLESS · XHTTP + TLS · TCP/443':`VLESS · REALITY · TCP/443 · SNI ${n.sni}`));
 if(site){
  const address=node(ready?'a':'span','small',n.domain);
  if(ready){
   address.href='https://'+n.domain+'/';
   address.rel='noopener noreferrer';
   address.target='_blank';
   address.classList.add('text-button');
  }
  line.append(address);
  if(n.applied>0){
   const applied=n.applied_egress_mode||'direct',desired=n.egress_mode||'direct';
   const route=egressName(applied);
   line.append(node('span','xray-egress',applied===desired?route:`Подтверждён ${route} · запрошен ${egressName(desired)}`));
  }
 }
 card.append(line);
 const exitError=n.egress_error||(egressErrors[n.error]?n.error:'');
 if(exitError){
  const rolledBack=n.egress_error&&n.egress_mode==='direct'&&n.applied_egress_mode==='direct';
  const retry=rolledBack?' Для повторной попытки выберите «Выход через WARP» в управлении сервером.':'';
  card.append(node('p','form-error','Не удалось изменить выход Xray. '+(xrayErrors[exitError]||egressError(exitError))+retry));
 }
 if(n.error&&n.error!==exitError)card.append(node('p','form-error',`${xrayErrors[n.error]||n.error} Повтор через 3 минуты.`));
 if(!n.error&&!ready)card.append(statusTag('Настраиваем Xray…','progress'));
 if(site&&!n.published&&ready)controls.append(actionButton('Проверить на устройстве',()=>openXrayPreview(server,n)));
 if(site&&n.applied>0){
  const check=node('button','button secondary','Диагностика памяти');
  check.type='button';
  check.setAttribute('aria-haspopup','dialog');
  check.addEventListener('click',()=>openMemoryCheck(server));
  tools.append(check);
 }
 const retry=actionButton('Применить Xray заново',async()=>{
  if(!confirm(`Повторно применить Xray на «${server.name}»? Активные подключения могут ненадолго прерваться.`))return;
  await api(path+'/xray',{method:'POST',body:'{}'});
  await loadServers();
 });
 retry.disabled=hardeningPending(server)||(!ready&&!n.error);
 (n.error&&n.error!==exitError?controls:tools).append(retry);
 if(site&&!n.applied&&n.error){
  const edit=actionButton('Исправить домен',()=>openXraySetup(server,n));
  edit.disabled=hardeningPending(server);
  controls.append(edit);
 }
 const publish=actionButton(n.published?'Скрыть из подписок':'Добавить в подписки',async()=>{
  const question=n.published?`Скрыть «${server.name}» из подписок устройств?`:`Добавить «${server.name}» в подписки устройств? При первой публикации пользователи получат уведомление.`;
  if(!confirm(question))return;
  await api(path+'/xray-publication',{method:'POST',body:JSON.stringify({published:!n.published})});
  await loadServers();
 },n.published?'secondary':'primary');
 publish.disabled=site&&!n.published&&!ready;
 (n.published?tools:controls).append(publish);
}
const memoryDialog=$('#memory-dialog'),memoryReport=$('#memory-report');
let memoryRequest;
memoryDialog.addEventListener('close',()=>{
 memoryRequest?.abort();
 memoryReport.replaceChildren();
});
async function openMemoryCheck(server){
 const {signal}=memoryRequest=new AbortController();
 $('#memory-host').textContent=server.name;
 $('#memory-status').hidden=false;
 openDialog('memory');
 memoryDialog.scrollTop=0;
 try{
  const data=await api(`/api/admin/servers/${server.id}/memory-check`,{method:'POST',body:'{}',signal});
  if(!signal.aborted&&memoryDialog.open)renderMemoryReport(data);
 }catch(error){
  if(!signal.aborted)$('.form-error',memoryDialog).textContent=error.message;
 }finally{
  if(!signal.aborted)$('#memory-status').hidden=true;
 }
}
function renderMemoryReport(data){
 const {total_kib,available_kib,swap_total_kib,swap_free_kib,containers,previous,kills}=data;
 const kib=n=>bytes(n*1024);
 const row=(label,value)=>{
  const line=node('p','memory-row');
  line.append(node('span','',label),node('strong','',value));
  return line;
 };
 const host=node('div','memory-host');
 host.append(row('Доступно RAM',kib(available_kib)+' из '+kib(total_kib)),
  row('Подкачка',swap_total_kib?kib(swap_total_kib-swap_free_kib)+' из '+kib(swap_total_kib):'Отключена'));
 const services=node('div','memory-services');
 for(const [key,name] of [['xray','Xray'],['caddy','Caddy']]){
  const service=node('section'),stats=containers?.[key];
  service.append(node('h3','',name));
  if(stats){
   service.append(row('Сейчас',bytes(stats.current)),row('Пик',stats.peak?bytes(stats.peak):'—'),
    row('Лимит',stats.limit?bytes(stats.limit):'Не задан'));
   if(stats.oom_kill)service.append(row('Остановки (OOM)',stats.oom_kill));
  }else service.append(node('p','muted','Нет данных о контейнере'));
  services.append(service);
 }
 const history=node('section','memory-history');
 history.append(node('h3','','Предыдущая загрузка VPS'));
 if(!previous.available)history.append(node('p','muted','Журнал предыдущей загрузки недоступен.'));
 else if(previous.kernel_oom||previous.oomd_kill){
  const count=previous.kernel_oom+previous.oomd_kill;
  history.append(row('Завершения из-за нехватки памяти',count));
  if(kills?.length&&kills.length<count)history.append(node('p','muted',`Показаны последние ${kills.length} событий`));
  for(const event of kills||[]){
   const name={xray:'Xray',caddy:'Caddy',dockerd:'Docker',other:'Процесс не определён'}[event.process]||event.process;
   const line=node('p','memory-event');
   line.append(node('strong','',name+(event.rss_kib?' · RSS '+kib(event.rss_kib):'')),
    node('span','muted',dateLabel(event.at)+' · '+(event.source==='kernel'?'Ядро Linux':'systemd-oomd')));
   history.append(line);
   if(event.tasks){
    const t=event.tasks;
    history.append(row('Анонимная память процесса',kib(t.victim_anon_kib)),
     node('p','muted','RSS в момент сбоя. Общие страницы могут учитываться несколько раз.'),
     row('Xray',kib(t.xray_kib)),row('Caddy',kib(t.caddy_kib)),row('Прочие процессы в журнале',kib(t.other_kib)));
   }
  }
 }else history.append(node('p','muted','В журнале нет записей о завершении процессов из-за нехватки памяти.'));
 if(previous.io_errors)history.append(row('Ошибки ввода-вывода',previous.io_errors));
 if(previous.hung_tasks)history.append(row('Зависшие задачи',previous.hung_tasks));
 memoryReport.replaceChildren(host,services,history);
}
const xraySetup=$('#xray-setup-form');
let xrayServer;
function updateXraySetup(){
 const {transport,domain,published}=xraySetup.elements;
 const site=transport.value==='xhttp';
 $('#xray-reality-options').hidden=published.disabled=site;
 $('#xray-site-options').hidden=domain.disabled=!site;
 domain.required=site;
 domain.setCustomValidity('');
 const ipv4=/^(?:\d{1,3}\.){3}\d{1,3}$/.test(xrayServer.hostname);
 const blocked=site&&(!ipv4||xrayServer.ssh_port===443);
 $('#xray-dns-help').textContent=blocked?
  'Сначала укажите в настройках сервера IPv4 для подключения по SSH и выберите SSH-порт, отличный от 443.':
  `Подключение идёт по домену. Для него нужна одна A-запись на ${xrayServer.hostname} без проксирования и без AAAA. После установки домен нельзя изменить.`;
 const submit=$('button[type=submit]',xraySetup);
 submit.disabled=blocked;
 submit.textContent=site||!published.checked?'Развернуть без публикации':'Развернуть';
}
function openXraySetup(server,current){
 xrayServer=server;
 xraySetup.reset();
 const {transport,domain}=xraySetup.elements;
 transport.value=current?'xhttp':'reality';
 $('#xray-transport').hidden=transport.disabled=!!current;
 domain.value=current?.domain||'';
 $('#xray-setup-title').textContent=current?'Исправить домен XHTTP':'Развернуть Xray';
 $('#xray-setup-host').textContent=`${server.name} · ${server.hostname}. Откройте TCP/443 в панели провайдера.`;
 updateXraySetup();
 openDialog('xray-setup');
 $('#xray-setup-dialog').scrollTop=0;
}
xraySetup.elements.transport.addEventListener('change',updateXraySetup);
xraySetup.elements.published.addEventListener('change',updateXraySetup);
xraySetup.elements.domain.addEventListener('input',event=>event.target.setCustomValidity(''));
$('#xray-setup-dialog').addEventListener('cancel',event=>{
 if(xraySetup.getAttribute('aria-busy')==='true')event.preventDefault();
});
bindForm('xray-setup',async form=>{
 const {transport,domain,published}=form.elements;
 const site=transport.value==='xhttp';
 const data=site?{transport:'xhttp',domain:domain.value.trim().toLowerCase(),published:false}:{published:published.checked};
 if(site&&!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(data.domain)){
  domain.setCustomValidity('Укажите домен без https://, порта и пути. Используйте латиницу или Punycode.');
  domain.reportValidity();
  return;
 }
 const controls=$$('button[data-close],input:not(:disabled),select:not(:disabled)',form);
 form.setAttribute('aria-busy','true');
 controls.forEach(el=>{el.disabled=true;});
 try{
  await api(`/api/admin/servers/${xrayServer.id}/xray`,{method:'POST',body:JSON.stringify(data)});
 }finally{
  form.removeAttribute('aria-busy');
  controls.forEach(el=>{el.disabled=false;});
 }
 $('#xray-setup-dialog').close();
 if(serverFilter==='new')serverFilter='xray';
 notify(data.published?'Установка Xray в очереди.':'Установка Xray в очереди. Сервер скрыт из подписок.');
 await loadServers();
});

const previewDialog=$('#xray-preview-dialog'),previewDevice=$('#xray-preview-device');
let previewRequest;
function clearXrayPreview(){
 previewRequest?.abort();
 $('#xray-preview-data').hidden=true;
 $('#xray-preview-qr').removeAttribute('src');
 $('#xray-preview-qr-error').hidden=true;
 $('#xray-preview-link').value='';
 $('#copy-xray-preview').textContent='Скопировать ссылку';
 $('#xray-preview-status').textContent='';
 $('.form-error',previewDialog).textContent='';
}
async function openXrayPreview(server,n){
 clearXrayPreview();
 const {signal}=previewRequest=new AbortController();
 $('#xray-preview-host').textContent=`${server.name} · ${n.domain}`;
 $('#xray-preview-status').textContent='Загружаем ваши устройства…';
 $('#xray-device-label').hidden=$('#xray-preview-enroll').hidden=true;
 previewDevice.replaceChildren(new Option('Выберите устройство',''));
 openDialog('xray-preview');
 previewDialog.scrollTop=0;
 try{
  const [devices,xray]=await Promise.all([api('/api/devices',{signal}),api('/api/xray',{signal})]);
  if(signal.aborted||!previewDialog.open)return;
  const enrolled=new Set(xray.devices.filter(d=>d.desired&&d.revision<=n.applied).map(d=>d.device_id));
  for(const d of devices){
   if(d.user_id===state.me.user.id&&d.platform!=='gateway'&&enrolled.has(d.id)){
    previewDevice.add(new Option(`${d.name} · ${platforms[d.platform]||d.platform}`,d.id));
   }
  }
  const empty=previewDevice.options.length===1;
  $('#xray-device-label').hidden=empty;
  $('#xray-preview-enroll').hidden=!empty;
  $('#xray-preview-status').textContent=empty?'В разделе «Устройства» выпустите Xray для своего устройства. Дождитесь применения и вернитесь к проверке.':'';
  previewDevice.onchange=()=>loadXrayPreview(server.id);
 }catch(e){
  if(!signal.aborted){
   $('#xray-preview-status').textContent='';
   $('.form-error',previewDialog).textContent=e.message;
  }
 }
}
async function loadXrayPreview(serverID){
 clearXrayPreview();
 if(!previewDevice.value)return;
 const {signal}=previewRequest=new AbortController();
 const path=`/api/admin/servers/${serverID}/xray-preview/${previewDevice.value}`;
 $('#xray-preview-status').textContent='Готовим ссылку…';
 try{
  const {link}=await api(path,{signal,cache:'no-store'});
  if(signal.aborted||!previewDialog.open)return;
  $('#xray-preview-link').value=link;
  const qr=$('#xray-preview-qr');
  qr.hidden=false;
  qr.src=path+'?qr=1';
  $('#xray-preview-data').hidden=false;
 }catch(e){
  if(!signal.aborted)$('.form-error',previewDialog).textContent=e.message;
 }finally{
  if(!signal.aborted)$('#xray-preview-status').textContent='';
 }
}
previewDialog.addEventListener('close',()=>{
 clearXrayPreview();
 previewDevice.onchange=null;
 previewDevice.replaceChildren();
});
$('#xray-preview-qr').addEventListener('error',event=>{
 if(!event.target.hasAttribute('src'))return;
 event.target.hidden=true;
 $('#xray-preview-qr-error').hidden=false;
});
$('#xray-preview-enroll').addEventListener('click',()=>{
 previewDialog.close();
 resetDeviceFilters();
 changeView('devices');
});
$('#copy-xray-preview').addEventListener('click',async event=>{
 const button=event.currentTarget,field=$('#xray-preview-link');
 try {await navigator.clipboard.writeText(field.value);button.textContent='Ссылка скопирована';}
 catch {field.select();button.textContent='Скопируйте выделенную ссылку';}
});
$('#copy-xray').addEventListener('click',async()=>{
 try {await navigator.clipboard.writeText($('#xray-url').value);$('#copy-xray').textContent='Подписка скопирована';}
 catch {$('#xray-url').select();}
});
$('#xray-import').addEventListener('close',()=>{
 $('#copy-xray').textContent='Скопировать подписку';
 $('#xray-import details').open=false;
 $('#xray-url').value='';$('#xray-links').value='';$('#xray-qr').removeAttribute('src');
});
