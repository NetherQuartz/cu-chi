'use strict';
Object.assign(actions,{
 'server.xray_egress_warp_queued':'Для Xray запрошен выход через WARP',
 'server.xray_egress_direct_queued':'Для Xray запрошен прямой выход'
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
  button.addEventListener('click',()=>{
   egressSelection={id:server.id,mode,xray:!!xray,owner:state.me.user.id};
   $('#egress-title').textContent=mode==='warp'?'Включить WARP для '+protocol+'?':'Включить прямой выход для '+protocol+'?';
   $('#egress-description').textContent=`Трафик ${protocol} на сервере «${server.name}» будет выходить в интернет ${mode==='warp'?'через Cloudflare':'с IP этого VPS'}.`;
   $('#egress-warp-help').hidden=mode!=='warp';
   const check=$('#egress-form').elements.accept_terms;check.checked=false;check.required=mode==='warp';check.disabled=mode!=='warp';
   openDialog('egress');
   $('#egress-dialog').scrollTop=0;
  });controls.append(button);
 }
 box.append(controls);return box;
}
bindForm('egress',async form=>{
 const selected=egressSelection;
 if(!selected||!adminView()||selected.owner!==state.me.user.id)throw new Error('Войдите как администратор и выберите сервер заново.');
 const path=`/api/admin/servers/${selected.id}/${selected.xray?'xray/':''}egress`;
 const data={mode:selected.mode,accept_terms:selected.mode==='warp'&&form.elements.accept_terms.checked};
 try{await api(path,{method:'POST',body:JSON.stringify(data)});}
 catch(e){throw new Error(egressError(e.message));}
 $('#egress-dialog').close();
 notify(selected.xray?'Переключение выхода Xray в очереди. Подписки сохранятся.':'Переключение выхода в очереди. Профили менять не нужно.');
 await loadServers();
});
