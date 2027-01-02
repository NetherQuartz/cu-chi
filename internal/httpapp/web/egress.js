'use strict';
Object.assign(actions,{
 'server.outbound_queued':'Запрошена настройка выходного сервера',
 'server.egress_outbound_queued':'Для AWG запрошен выход через свой сервер',
 'server.xray_egress_outbound_queued':'Для Xray запрошен выход через свой сервер',
 'server.xray_egress_warp_queued':'Для Xray запрошен выход через WARP',
 'server.xray_egress_direct_queued':'Для Xray запрошен прямой выход',
 'server.warp_reconnect_requested':'Запрошено переподключение WARP'
});
let egressSelection = null;
const egressErrors={
 warp_registration_failed:'Не удалось зарегистрировать WARP. Проверьте доступ VPS к Cloudflare.',
 warp_configuration_invalid:'Cloudflare вернул неподдерживаемую конфигурацию WARP. Переключение остановлено.',
 warp_egress_failed:'Проверка выхода через WARP не прошла. Проверьте состояние сервера.',
 egress_rollback_failed:'Не удалось восстановить прежний выход. Проверьте маршрут и заново примените настройки.',
 wireguard_module_missing:'В ядре VPS недоступен обычный WireGuard.',
 host_key_mismatch:'Изменился ключ SSH-хоста. Сверьте отпечаток через консоль провайдера.',
 outbound_ip_mismatch:'Внешний IP не совпал с адресом выходного сервера.',
 outbound_configuration_invalid:'Проверьте настройки WireGuard на выходном сервере.',
 outbound_deploy_failed:'Не удалось настроить выходной сервер. Проверьте доступ по SSH и порт WireGuard.',
 outbound_egress_failed:'Не удалось подтвердить выход через выбранный сервер. Проверьте соединение между VPS.',
 outbound_unavailable:'Выходной сервер сейчас недоступен.',
 outbound_rollback_failed:'Не удалось вернуть предыдущую конфигурацию выходного сервера. Проверьте VPS.'
};
function egressError(code) {
 if(code==='SSH host key fingerprint mismatch')return egressErrors.host_key_mismatch;
 return egressErrors[code]||code;
}
function egressName(mode,id){
 if(mode==='outbound'){
  const server=state.servers.find(s=>s.id===id&&s.outbound);
  return server?`выход через «${server.name}»`:'выходной сервер';
 }
 return mode==='warp'?'WARP':'прямой выход';
}
function sameEgress(source){
 return (source.egress_mode||'direct')===(source.applied_egress_mode||'direct')&&
  (source.egress_mode!=='outbound'||source.outbound_id===source.applied_outbound_id);
}
function egressSummary(source){
 const applied=egressName(source.applied_egress_mode,source.applied_outbound_id);
 return sameEgress(source)?applied:`Подтверждён ${applied} · запрошен ${egressName(source.egress_mode,source.outbound_id)}`;
}
const warpSteps={
 queued:'Переподключение в очереди',running:'Переподключаем WARP',
 verifying:'Проверяем выход после переподключения',recovered:'Переподключение прошло успешно',
 failed:'Попытка не удалась',cancelled:'Переподключение отменено'
};
function reconnectingWarp(check){
 return ['queued','running','verifying'].includes(check?.reconnect_state);
}
function openEgress(server,xray,mode,exits=[]){
 const service=xray?'Xray':'AmneziaWG';
 const reconnect=mode==='reconnect',outbound=mode==='outbound';
 egressSelection={id:server.id,mode,xray:!!xray,owner:state.me.user.id};
 $('#egress-title').textContent=reconnect?'Переподключить WARP?':outbound?`Выход для ${service}`:`Включить ${egressName(mode)} для ${service}?`;
 $('#egress-description').textContent=reconnect?
  `На сервере «${server.name}» заново подключим ${service} к WARP. Прямой выход останется выключенным. Смена внешнего IP не гарантирована.`:
  outbound?`«${server.name}» передаст трафик через WireGuard. Если связь с выходным сервером пропадёт, трафик остановится.`:
  `Трафик ${service} на сервере «${server.name}» будет выходить в интернет ${mode==='warp'?'через Cloudflare':'с IP этого VPS'}.`;
 const select=$('#egress-form').elements.outbound_id;
 $('#egress-outbound').hidden=select.disabled=!outbound;
 select.required=outbound;
 select.replaceChildren(...exits.map(s=>new Option(`${s.name} · ${s.hostname}`,s.id)));
 if(exits.length>1)select.insertBefore(new Option('Выберите сервер','',true,true),select.firstChild);
 $('#egress-warp-help').hidden=mode!=='warp';
 const check=$('#egress-form').elements.accept_terms;
 check.checked=false;check.required=mode==='warp';check.disabled=mode!=='warp';
 $('#egress-form button[type=submit]').textContent=reconnect?'Переподключить':'Применить';
 openDialog('egress');
 $('#egress-dialog').scrollTop=0;
}
function warpAddresses(sample){
 const row=node('dl','warp-addresses');
 for(const [name,value] of [['AWS',sample.external_ip],['Cloudflare',sample.trace_ip]]){
  row.append(node('dt','',name),node('dd','',value||'—'));
 }
 return row;
}
function openWarpHistory(server,check){
 if(!adminView())return;
 $('#warp-history-server').textContent=server.name+' · '+(check.protocol==='awg'?'AmneziaWG':'Xray');
 const list=$('#warp-history-list');
 list.replaceChildren();
 for(const sample of check.ip_history){
  const entry=node('li'),time=node('time','',dateLabel(sample.at));
  time.dateTime=sample.at;
  entry.append(time,warpAddresses(sample));
  list.append(entry);
 }
 const dialog=$('#warp-history-dialog');
 dialog.showModal();
 dialog.scrollTop=0;
}
const warpResolvers=['1.1.1.1','1.0.0.1','8.8.8.8'];
const warpTargets={trace:'WARP · 1.1.1.1',trace_alt:'WARP · 1.0.0.1',numeric:'Google по IP',google:'Google',apple:'Apple',aws:'AWS'};
function warpOutcome(value){
 if(/^http_[1-5]\d\d$/.test(value))return 'HTTP '+value.slice(5);
 return ({
  ok:'Успешно',off:'Без WARP',timeout:'Тайм-аут',dns:'Ошибка DNS',connect:'Нет связи',
  tls:'Ошибка TLS',invalid:'Неверный ответ',proxy:'Ошибка прокси'
 })[value]||'Нет данных';
}
function warpMeasurements(diagnostics,protocol){
 const grid=node('div','warp-measurements');
 function group(title){
  const section=node('section'),list=node('dl');
  section.append(node('strong','',title),list);
  grid.append(section);
  return (key,value,warning=false)=>list.append(node('dt','',key),node('dd',warning?'host-warning':'',value));
 }
 const dns=group('DNS · UDP');
 for(const address of warpResolvers){
  const value=diagnostics.dns?.[address];
  dns(address,warpOutcome(value),value&&value!=='ok');
 }
 const https=group('HTTPS');
 for(const [key,label] of Object.entries(warpTargets)){
  const value=diagnostics.https?.[key];
  https(label,warpOutcome(value),value&&value!=='ok');
 }
 const m=diagnostics.metrics;
 if(m){
  // AWG bytes come from the WireGuard peer. Drops and UDP errors always
  // refer to the runtime's network namespace, not to one connection.
  const source=protocol==='awg'?' (WG)':'';
  const counters=[
   ['rx_bytes','Получено'+source,bytes],['tx_bytes','Отправлено'+source,bytes],
   ['udp_in_errors','Ошибки приёма UDP'],['udp_buffer_errors','Переполнения буфера UDP'],
   ['rx_dropped','Отброшено на входе'],['tx_dropped','Отброшено на выходе']
  ].filter(([key])=>Number.isFinite(m[key]));
  if(counters.length){
   const section=group(protocol==='awg'?'Счётчики AmneziaWG':'Счётчики контейнера Xray');
   for(const [key,label,format=countFormatter.format] of counters)section(label,format(m[key]));
  }
  if(protocol==='awg'&&Number.isFinite(m.handshake_age_seconds)){
   const age=m.handshake_age_seconds;
   grid.append(node('div','warp-handshake','С последнего рукопожатия WireGuard · '+countFormatter.format(age)+' с'));
  }
 }
 return grid;
}
function warpDiagnostics(check){
 const details=node('details','warp-diagnostics');
 details.append(node('summary','','Диагностика WARP'));
 if(check.diagnostics){
  details.append(node('div','small','Проверка · '+dateLabel(check.checked_at)));
  if(['dns','trace','services','uncertain'].includes(check.diagnostics.cause)){
   details.append(node('div','small','При таком сбое WARP автоматически не перезапускается.'));
  }
  details.append(warpMeasurements(check.diagnostics,check.protocol));
 }
 // The current failed probe is already visible above. Older portal versions
 // only supplied last_failure and had no detailed history.
 const entries=(check.recent_failures||[]).filter(f=>f.checked_at&&Date.parse(f.checked_at)!==Date.parse(check.checked_at));
 if(entries.length){
  details.append(node('strong','','Предыдущие сбои'));
  for(const sample of entries){
   const item=node('details','warp-failure'),summary=node('summary');
   const when=node('time','',dateLabel(sample.checked_at));
   when.dateTime=sample.checked_at;
   summary.append(when,' · '+(warpCauses[sample.diagnostics?.cause]||warpResults[sample.result]||'Нет данных'));
   item.append(summary);
   if(sample.diagnostics)item.append(warpMeasurements(sample.diagnostics,check.protocol));
   else appendWarpControls(item,sample);
   details.append(item);
  }
 }
 return details;
}
function appendWarpControls(container,sample){
 if(sample.tested!==3||!Array.isArray(sample.controls))return;
 const list=node('ul','warp-controls');
 list.setAttribute('aria-label','Внешние проверки');
 for(const name of ['Google','Apple','AWS']){
  const ok=sample.controls.includes(name.toLowerCase());
  const item=node('li',ok?'':'host-warning',(ok?'✓ ':'✕ ')+name);
  item.setAttribute('aria-label',name+' · '+(ok?'проверка прошла':'проверка не прошла'));
  list.append(item);
 }
 if(sample.diagnostics?.dns){
  const count=warpResolvers.filter(ip=>sample.diagnostics.dns[ip]==='ok').length;
  list.append(node('li',count===warpResolvers.length?'':'host-warning',`DNS · ${count} из ${warpResolvers.length}`));
 }
 container.append(list);
}
function warpTools(server,xray,check,disabled){
 const tools=node('div','warp-tools'),controls=node('div','card-actions');
 const inProgress=reconnectingWarp(check);
 const cooldown=Date.parse(check.next_allowed_at)>Date.now();
 const failedProbe=check.tested===3&&['partial','data','off'].includes(check.result);
 if(failedProbe)tools.append(node('div','small',warpProbeLabel(check)));
 appendWarpControls(tools,check);
 if(check.trace_ip||check.external_ip){
  const stamp=node('time','small','Замер IP · '+dateLabel(check.checked_at));
  if(check.checked_at)stamp.dateTime=check.checked_at;
  tools.append(stamp,warpAddresses(check));
 }
 if(warpSteps[check.reconnect_state]){
  const status=node('div','warp-attempt');
  const unconfirmed=check.reconnect_state==='recovered'&&check.incident_id;
  const title=unconfirmed?'Ждём подтверждения восстановления':warpSteps[check.reconnect_state];
  const tone=inProgress||unconfirmed?'progress':check.reconnect_state==='failed'?'warning':'';
  const details=[check.automatic?'Автоматически':'Вручную'];
  if(check.attempts>1&&!check.auto_attempts)details.push('Всего попыток · '+check.attempts);
  if(check.reconnect_at)details.push(dateLabel(check.reconnect_at));
  status.append(statusTag(title,tone),node('span','small',details.join(' · ')));
  tools.append(status);
  const result=check.reconnect_error||(Date.parse(check.checked_at)>=Date.parse(check.reconnect_at)?check.result:'');
  if(check.reconnect_state==='failed'&&!(failedProbe&&result===check.result)){
   const reason=warpResults[result]||'Проверка после переподключения ещё не завершена';
   tools.append(node('p','small',reason));
  }
 }
 const retry=[];
 if(check.auto_attempts>0)retry.push('Автоматических попыток за время сбоя · '+check.auto_attempts);
 if(check.retry_limited)retry.push('Достигнут часовой лимит автоповторов');
 if(check.retry_at)retry.push('Проверка перед автоповтором · '+dateLabel(check.retry_at));
 if(retry.length)tools.append(node('p','small warp-retry',retry.join(' · ')));
 const last=check.last_failure;
 if(check.diagnostics||check.recent_failures?.length)tools.append(warpDiagnostics(check));
 if(last?.checked_at&&last.checked_at!==check.checked_at&&!check.recent_failures?.length){
  const previous=node('div','warp-last-failure small');
  const time=node('time','',dateLabel(last.checked_at));
  time.dateTime=last.checked_at;
  previous.append('Последний сбой · ',time,node('div','',warpProbeLabel(last)));
  appendWarpControls(previous,last);
  tools.append(previous);
 }
 const reconnect=actionButton('Переподключить WARP',()=>openEgress(server,xray,'reconnect'));
 reconnect.setAttribute('aria-haspopup','dialog');
 reconnect.disabled=disabled||inProgress||cooldown;
 controls.append(reconnect);
 if(check.ip_history?.length){
  const history=actionButton('История IP',()=>openWarpHistory(server,check));
  history.setAttribute('aria-haspopup','dialog');
  controls.append(history);
 }
 tools.append(controls);
 if(cooldown&&!inProgress)tools.append(node('p','small','Вручную можно повторить с '+dateLabel(check.next_allowed_at)));
 return tools;
}
function egressControl(server,busy,xray) {
 const source=xray||server,protocol=xray?'Xray':'AmneziaWG';
 const desired=source.egress_mode||'direct',applied=source.applied_egress_mode||'direct';
 const failure=xray?xray.egress_error||xray.error:server.vpn_error;
 const pending=xray?xray.applied<xray.revision&&!xray.error:busy;
 // Legacy mixed servers share a single WARP registration. Wait for the
 // other protocol to confirm direct egress before offering WARP here.
 const other=xray?server:xrayNode(server);
 const supportsWarp=!xray||xray.transport==='xhttp';
 const conflict=supportsWarp&&(other?.egress_mode==='warp'||other?.applied_egress_mode==='warp');
 const box=node('div','egress-control');
 const title='Выход в интернет · '+protocol;
 box.setAttribute('role','group');
 box.setAttribute('aria-label',title);
 box.append(node('strong','',title),node('p','small','Последний подтверждённый режим · '+egressName(applied,source.applied_outbound_id)));
 if(!sameEgress(source))box.append(node('p','small muted',`Запрошен ${egressName(desired,source.outbound_id)} · ${pending?'применяется':'не подтверждён'}`));
 if(conflict)box.append(node('p','small muted',`Для WARP сначала переключите ${xray?'AmneziaWG':'Xray'} на другой выход и дождитесь подтверждения.`));
 const controls=node('div','card-actions');
 const exits=state.servers.filter(s=>!s.deleted_at&&s.outbound&&s.id!==server.id);
 const ready=exits.filter(s=>s.outbound.state==='ready'&&!hardeningPending(s)&&!s.vpn_error);
 const available=ready.filter(s=>desired!=='outbound'||s.id!==source.outbound_id||(!pending&&(!sameEgress(source)||failure)));
 const modes=[['direct','Прямой выход']];
 if(supportsWarp)modes.push(['warp','Выход через WARP']);
 if(ready.length)modes.push(['outbound','Через свой сервер']);
 for(const [mode,label] of modes){
  const button=node('button','button secondary',label);
  button.type='button';
  button.setAttribute('aria-haspopup','dialog');
  const duplicate=mode==='outbound'?!available.length:mode===desired&&(pending||mode===applied&&!failure);
  button.disabled=duplicate||(mode==='warp'&&conflict)||(!!xray&&hardeningPending(server));
  button.addEventListener('click',()=>openEgress(server,xray,mode,mode==='outbound'?available:[]));
  controls.append(button);
 }
 if(!ready.length){
  controls.append(exits.length?actionButton('К выходным серверам',()=>{
   $('#server-search').value='';
   serverFilter='outbound';
   renderServers();
   $('#server-filters [data-filter="outbound"]').scrollIntoView({block:'start'});
  }):actionButton('Добавить выходной сервер',()=>openServerForm(null,'outbound')));
 }
 box.append(controls);
 const health=state.health?.find(h=>h.server_id===server.id);
 if(adminView()&&applied==='warp'&&health?.warp?.protocol===(xray?'xhttp':'awg')){
  const blocked=desired!==applied||busy||pending||xray?.error||conflict||hardeningPending(server)||Date.parse(health.maintenance_until)>Date.now();
  box.append(warpTools(server,xray,health.warp,blocked));
 }
 return box;
}
bindForm('egress',async form=>{
 const selected=egressSelection;
 if(!selected||!adminView()||selected.owner!==state.me.user.id)throw new Error('Войдите как администратор и выберите сервер заново.');
 if(selected.mode==='reconnect'){
  await api(`/api/admin/servers/${selected.id}/warp/reconnect`,{method:'POST',body:JSON.stringify({protocol:selected.xray?'xhttp':'awg'})});
  $('#egress-dialog').close();
  notify('Переподключение WARP в очереди');
  await loadServers();
  return;
 }
 const path=`/api/admin/servers/${selected.id}/${selected.xray?'xray/':''}egress`;
 const data={mode:selected.mode,accept_terms:selected.mode==='warp'&&form.elements.accept_terms.checked};
 if(selected.mode==='outbound')data.outbound_id=form.elements.outbound_id.value;
 try{await api(path,{method:'POST',body:JSON.stringify(data)});}
 catch(e){throw new Error(egressError(e.message));}
 $('#egress-dialog').close();
 notify(selected.xray?'Переключение выхода Xray в очереди. Подписки сохранятся.':'Переключение выхода в очереди. Профили менять не нужно.');
 await loadServers();
});
