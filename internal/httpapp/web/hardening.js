'use strict';
Object.assign(actions,{
 'server.hardening_requested':'Запрошено изменение защиты VPS',
 'server.hardened':'Применена защита VPS',
 'server.hardening_disabled':'Отключена защита VPS',
 'server.hardening_failed':'Не удалось изменить защиту VPS'
});
function hardeningPending(server){
 return ['queued','running'].includes(server.hardening_state);
}
function originalSSHPort(server){
 return server.hardening_enabled?server.hardening_original_port:server.ssh_port;
}
function renderHardening(card,server,busy){
 const xray=state.xrayNodes.find(n=>n.id===server.id);
 const enabled=server.hardening_enabled, pending=hardeningPending(server);
 if(!server.endpoint&&!xray&&!server.outbound?.applied_at&&!enabled&&!pending)return;
 const box=node('div','egress-control');
 box.append(node('strong','','Защита VPS'));
 if(pending){
  box.append(node('p','small muted',server.hardening_state==='queued'?'Изменение защиты в очереди…':'Применяем правила и проверяем доступ по SSH…'));
 }else if(originalSSHPort(server)===443){
  box.append(node('p','small muted','Для включения защиты перенесите SSH с TCP/443 на другой порт на VPS и обновите его в панели.'));
 }else{
  if(server.hardening_state==='failed')box.append(node('p','form-error',server.hardening_error||'Не удалось изменить защиту VPS. Проверьте доступ по SSH.'));
  if(enabled){
   const source=server.hardening_source?`только с IP ${server.hardening_source}`:'с любого IP';
   box.append(node('p','small',`SSH · TCP/${server.ssh_port} · ${source}`));
  }else{
   box.append(node('p','small muted','Закройте лишние порты и ограничьте доступ по SSH.'));
  }
  const controls=node('div','card-actions');
  const button=(label,turnOn)=>{
   const b=node('button','button secondary',label);
   b.disabled=busy||!!(xray&&xray.applied<xray.revision&&!xray.error);
   b.addEventListener('click',()=>openHardening(server,turnOn,!!xray));
   controls.append(b);
  };
  if(!server.outbound||server.outbound.applied_at)button(enabled?'Изменить защиту':'Настроить защиту',true);
  if(enabled)button('Отключить защиту',false);
  box.append(controls);
 }
 card.append(box);
}

const hardeningForm=$('#hardening-form');
let hardeningSelection;
function previewHardening(){
 const {server,xray}=hardeningSelection;
 const {ssh_port:field,restrict_ssh,confirm}=hardeningForm.elements;
 confirm.checked=false;
 const port=field.valueAsNumber, original=originalSSHPort(server);
 field.setCustomValidity(port===443||port<1024&&port!==original?`Укажите порт от 1024 до 65535 или исходный порт ${original}.`:'');
 const ssh=field.validity.valid?`TCP/${port}`:'укажите порт';
 const source=restrict_ssh.checked?'только с IP NAS':'с любого IP';
 const ports=$('#hardening-ports');
 ports.replaceChildren(node('li','',`SSH · ${ssh} · ${source}`));
 if(xray)ports.append(node('li','','Xray · TCP/443'));
 if(server.endpoint)ports.append(node('li','',`AmneziaWG · UDP/${server.vpn_port}`));
 if(server.outbound)ports.append(node('li','',`WireGuard · UDP/${server.outbound.port}`));
}
function openHardening(server,enabled,xray){
 hardeningSelection={server,enabled,xray};
 const form=hardeningForm, original=originalSSHPort(server);
 form.reset();
 $('#hardening-title').textContent=enabled?'Защита VPS':'Отключить защиту VPS?';
 $('#hardening-host').textContent=`${server.name} · ${server.hostname} · текущий SSH-порт ${server.ssh_port}`;
 const options=$('#hardening-options');
 options.hidden=options.disabled=!enabled;
 $('#hardening-disable-help').hidden=enabled;
 if(enabled){
  form.elements.ssh_port.value=server.ssh_port;
  form.elements.restrict_ssh.checked=!!server.hardening_source;
  $('#hardening-port-help').textContent=`Исходный порт ${original} или от 1024 до 65535. Случайный порт может быть занят.`;
  previewHardening();
 }else{
  $('#hardening-disable-help').textContent=`SSH вернётся на TCP/${original}. Панель удалит свои правила. Другие службы VPS и контейнеры снова могут стать доступны из интернета.`;
 }
 $('#hardening-recovery').textContent=`Разрешите ${enabled?'выбранный порт SSH':`TCP/${original}`} в панели провайдера. Проверьте доступ к аварийной консоли.`;
 $('#hardening-confirm').textContent=enabled?'Подтверждаю изменение доступа':'Подтверждаю отключение защиты';
 $('button[type="submit"]',form).textContent=enabled?'Применить':'Отключить';
 openDialog('hardening');
 $('#hardening-dialog').scrollTop=0;
}
$('#hardening-options').addEventListener('input',previewHardening);
$('#suggest-ssh-port').addEventListener('click',()=>{
 const field=hardeningForm.elements.ssh_port;
 let port;
 do {port=1024+Math.floor(Math.random()*(65536-1024));} while(port===field.valueAsNumber);
 field.value=port;
 previewHardening();
});
$('#hardening-dialog').addEventListener('cancel',event=>{
 if(hardeningForm.getAttribute('aria-busy')==='true')event.preventDefault();
});
bindForm('hardening',async form=>{
 const {server,enabled,xray}=hardeningSelection;
 const data={edit_revision:server.edit_revision,enabled,confirm:form.elements.confirm.checked};
 if(enabled){
  data.ssh_port=form.elements.ssh_port.valueAsNumber;
  data.restrict_ssh=form.elements.restrict_ssh.checked;
  data.awg_port=server.endpoint?server.vpn_port:server.outbound?.port||0;
  data.xray=xray;
 }
 const controls=$$('button[data-close],fieldset:not(:disabled),input[name=confirm]',form);
 form.setAttribute('aria-busy','true');
 controls.forEach(el=>{el.disabled=true;});
 try{
  await api(`/api/admin/servers/${server.id}/hardening`,{method:'POST',body:JSON.stringify(data)});
 }finally{
  form.removeAttribute('aria-busy');
  controls.forEach(el=>{el.disabled=false;});
 }
 $('#hardening-dialog').close();
 notify('Изменение защиты поставлено в очередь.');
 await loadServers();
});
