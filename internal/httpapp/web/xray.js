'use strict';
function xrayButton(label,action) {
 const button=node('button','button secondary',label);
 button.addEventListener('click',async()=>{
  button.disabled=true;
  try { await action(); } catch(e) { notify(e.message); } finally { button.disabled=false; }
 });
 return button;
}
const xrayErrors={
 xhttp_dns_mismatch:'Проверьте DNS. Нужна одна запись A с IPv4 этого VPS, без проксирования и без AAAA.',
 xhttp_tls_failed:'Не удалось получить или проверить сертификат. Проверьте DNS и доступность TCP/443.',
 xhttp_port_busy:'На VPS занят TCP-порт 443. Освободите его перед установкой.',
 xhttp_proxy_failed:'Не удалось подключиться к Xray через HTTPS. Проверьте настройки сайта на VPS.',
 xhttp_site_failed:'Сайт не ответил на проверку по HTTPS.',
 xhttp_runtime_failed:'Не удалось запустить Xray на VPS.',
 xhttp_rollback_failed:'Не удалось вернуть предыдущую конфигурацию. Проверьте сервер через консоль провайдера.'
};
function renderXrayServer(card,server) {
 const box=node('div','egress-control xray-control'),n=state.xrayNodes.find(x=>x.id===server.id);
 const controls=node('div','card-actions');
 box.append(node('strong','',!n?'Xray · VLESS':n.transport==='xhttp'?'Xray · VLESS + XHTTP + TLS':'Xray · VLESS + REALITY'));
 const path=`/api/admin/servers/${server.id}`;
 if(!n){
  const deploy=xrayButton('Развернуть Xray',()=>openXraySetup(server));
  deploy.disabled=hardeningPending(server)||server.hardening_enabled;
  box.append(node('p','small muted','Выберите REALITY или XHTTP с собственным HTTPS-сайтом.'));
  controls.append(deploy);
 }else{
  const site=n.transport==='xhttp',ready=!n.error&&n.applied===n.revision&&n.applied>0;
  if(site){
   const address=node(ready?'a':'span','small',n.domain);
   if(ready){
    address.href='https://'+n.domain+'/';
    address.rel='noopener noreferrer';
    address.target='_blank';
    address.classList.add('text-button');
   }
   const line=node('p');
   line.append(address);
   box.append(line);
  }
  const status=n.error?`${xrayErrors[n.error]||n.error} Повтор через 3 минуты.`:ready?
   `Готов · TCP/443 · ${site?'HTTPS':`SNI ${n.sni}`} · прямой выход`:
   site&&!n.applied?'Идёт установка сайта и проверка Xray…':'Ожидается применение…';
  box.append(node('p',n.error?'form-error':'small muted',status));
  box.append(node('p','small muted',n.published?'Включён в подписки устройств':'Скрыт из подписок устройств'));
  if(site&&!n.published&&ready)controls.append(xrayButton('Проверить на устройстве',()=>openXrayPreview(server,n)));
  const retry=xrayButton('Повторить применение Xray',async()=>{
   if(!confirm(`Повторно применить Xray на «${server.name}»? Активные подключения могут ненадолго прерваться.`))return;
   await api(path+'/xray',{method:'POST',body:'{}'});
   await loadServers();
  });
  retry.disabled=hardeningPending(server)||(!ready&&!n.error);
  controls.append(retry);
  if(site&&!n.applied&&n.error){
   const edit=xrayButton('Исправить домен',()=>openXraySetup(server,n));
   edit.disabled=hardeningPending(server);
   controls.append(edit);
  }
  const publish=xrayButton(n.published?'Скрыть из подписок':'Добавить в подписки',async()=>{
   if(!n.published&&!confirm(`Добавить «${server.name}» в подписки устройств? При первой публикации пользователи получат уведомление.`))return;
   await api(path+'/xray-publication',{method:'POST',body:JSON.stringify({published:!n.published})});
   await loadServers();
  });
  publish.disabled=site&&!n.published&&!ready;
  controls.append(publish);
 }
 box.append(controls);
 card.append(box);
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
 $('#devices-mine').checked=true;
 changeView('devices');
});
$('#copy-xray-preview').addEventListener('click',async event=>{
 const button=event.currentTarget,field=$('#xray-preview-link');
 try {await navigator.clipboard.writeText(field.value);button.textContent='Ссылка скопирована';}
 catch {field.select();button.textContent='Скопируйте выделенную ссылку';}
});
function renderXrayDevice(card,device) {
 const {devices,servers}=state.xray;
 const grant=devices.find(d=>d.device_id===device.id);
 const history=state.xray.archived_servers[device.id]||[];
 const canPreview=state.xray.preview_available&&state.me.user.role==='admin'&&device.user_id===state.me.user.id;
 if(!servers.length&&!grant&&!history.length&&!canPreview)return;
 const box=node('div','egress-control'),path=`/api/devices/${device.id}/xray`;
 box.append(node('strong','','Xray · VLESS'));
 if(history.length)box.append(node('p','small muted',`Прежние серверы: ${history.join(', ')}`));
 if(!grant&&!servers.length&&!canPreview){card.append(box);return;}
 if(canPreview&&!servers.length&&(!grant||grant.desired))box.append(node('p','small muted',grant?'Откройте «Серверы» → «Проверить на устройстве».':'Выпустите Xray для проверки скрытого сервера.'));
 if(!grant)box.append(xrayButton('Выпустить Xray',async()=>{
  await api(path,{method:'POST'});await loadDevices();
 }));
 else if(!grant.desired)box.append(node('p','small muted','Ожидается подтверждение отзыва от серверов'));
 else {
  if(servers.some(n=>n.applied>=grant.revision))box.append(xrayButton('Подключить Xray',async()=>{
   const data=await api(path+'/import');
   $('#xray-url').value=data.subscription;$('#xray-links').value=data.links.join('\n');$('#xray-qr').src=path+'/import?qr=1';$('#xray-import').showModal();
  }));
  else if(servers.length||!canPreview)box.append(node('p','small muted',servers.length?'Подписка появится после применения на сервере':'Доступных серверов Xray пока нет'));
  box.append(xrayButton('Отозвать Xray',async()=>{
   if(confirm(`Отозвать доступ Xray для «${device.name}» на всех серверах?`)){await api(path,{method:'DELETE'});await loadDevices();}
  }));
 }
 card.append(box);
}
$('#copy-xray').addEventListener('click',async()=>{
 try {await navigator.clipboard.writeText($('#xray-url').value);notify('Подписка скопирована');}
 catch {$('#xray-url').select();}
});
$('#xray-import').addEventListener('close',()=>{
 $('#xray-url').value='';$('#xray-links').value='';$('#xray-qr').removeAttribute('src');
});
