'use strict';
Object.assign(actions,{
 'server.xray_egress_warp_queued':'Для Xray запрошен выход через WARP',
 'server.xray_egress_direct_queued':'Для Xray запрошен прямой выход',
 'server.warp_reconnect_requested':'Запрошено переподключение WARP'
});
let egressSelection = null;
const egressErrors={
 warp_registration_failed:'Не удалось зарегистрировать WARP. Проверьте доступ VPS к Cloudflare.',
 warp_configuration_invalid:'Cloudflare вернул неподдерживаемую конфигурацию WARP. Переключение остановлено.',
 warp_egress_failed:'Проверка выхода через WARP не прошла. Проверьте состояние сервера.',
 egress_rollback_failed:'Не удалось восстановить прежний выход. Проверьте сервер и выберите прямой выход.',
 wireguard_module_missing:'В ядре VPS недоступен обычный WireGuard, необходимый для WARP.'
};
function egressError(code) {
 return egressErrors[code]||code;
}
const egressName=mode=>mode==='warp'?'WARP':'прямой выход';
const warpSteps={
 queued:'Переподключение в очереди',running:'Переподключаем WARP',
 verifying:'Проверяем выход после переподключения',recovered:'Переподключение прошло успешно',
 failed:'Попытка не удалась',cancelled:'Переподключение отменено'
};
function reconnectingWarp(check){
 return ['queued','running','verifying'].includes(check?.reconnect_state);
}
function openEgress(server,xray,mode){
 const service=xray?'Xray':'AmneziaWG';
 const reconnect=mode==='reconnect';
 egressSelection={id:server.id,mode,xray:!!xray,owner:state.me.user.id};
 $('#egress-title').textContent=reconnect?'Переподключить WARP?':`Включить ${egressName(mode)} для ${service}?`;
 $('#egress-description').textContent=reconnect?
  `На сервере «${server.name}» заново подключим ${service} к WARP. Прямой выход останется выключенным.`:
  `Трафик ${service} на сервере «${server.name}» будет выходить в интернет ${mode==='warp'?'через Cloudflare':'с IP этого VPS'}.`;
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
 if(last?.checked_at&&last.checked_at!==check.checked_at){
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
 const conflict=other?.egress_mode==='warp'||other?.applied_egress_mode==='warp';
 const box=node('div','egress-control');
 const title='Выход в интернет · '+protocol;
 box.setAttribute('role','group');
 box.setAttribute('aria-label',title);
 box.append(node('strong','',title),node('p','small','Последний подтверждённый режим · '+egressName(applied)));
 if(desired!==applied)box.append(node('p','small muted',`Запрошен ${egressName(desired)} · ${pending?'применяется':'не подтверждён'}`));
 if(conflict)box.append(node('p','small muted',`Для WARP сначала переключите ${xray?'AmneziaWG':'Xray'} на прямой выход и дождитесь подтверждения.`));
 const controls=node('div','card-actions');
 for(const [mode,label] of [['direct','Прямой выход'],['warp','Выход через WARP']]){
  const button=node('button','button secondary',label);
  button.type='button';
  button.setAttribute('aria-haspopup','dialog');
  const duplicate=mode===desired&&(pending||mode===applied&&!failure);
  button.disabled=duplicate||(mode==='warp'&&conflict)||(!!xray&&hardeningPending(server));
  button.addEventListener('click',()=>openEgress(server,xray,mode));
  controls.append(button);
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
 try{await api(path,{method:'POST',body:JSON.stringify(data)});}
 catch(e){throw new Error(egressError(e.message));}
 $('#egress-dialog').close();
 notify(selected.xray?'Переключение выхода Xray в очереди. Подписки сохранятся.':'Переключение выхода в очереди. Профили менять не нужно.');
 await loadServers();
});
