'use strict';
Object.assign(actions, {'gateway.registered':'Шлюз добавлен','gateway.check_queued':'Запрошена проверка шлюза','gateway.deploy_queued':'Запрошено развёртывание шлюза'});
let gatewayLoad=0,gatewaySnapshot;
const gatewayChoices=new Map();
async function loadGateways(){
 const request=++gatewayLoad;
 const [gateways,keys,profiles,vpn,xray]=await Promise.all(['/api/admin/gateways','/api/admin/ssh-keys','/api/profiles','/api/vpn','/api/admin/xray'].map(path=>api(path)));
 if(request!==gatewayLoad||!adminView())return;
 const select=$('#gateway-form').elements.ssh_key_id,selected=select.value;
 select.replaceChildren();
 if(!keys.length)select.append(new Option('Добавьте ключ в разделе «Серверы»',''));
 for(const k of keys)select.append(new Option(k.name,k.id));
 if(keys.some(k=>k.id===selected))select.value=selected;
 const ids=new Set(gateways.map(g=>g.device_id));
 const current=profiles.filter(p=>ids.has(p.device_id)&&p.desired);
 const snapshot=JSON.stringify([gateways,current,vpn,xray]);
 if(gatewaySnapshot===snapshot)return;
 $('#gateway-empty').hidden=gateways.length>0;
 updateInventory($('#gateways'),gateways,g=>gatewayCard(g,current.find(p=>p.device_id===g.device_id),vpn,xray));
 gatewaySnapshot=snapshot;
}
function gatewayCard(g,current,vpn,xray){
 const card=node('article','device-card'),head=node('header','inventory-head'),name=node('div','identity');
 const icon=node('span','platform-icon');
 icon.append(node('span','os-logo os-gateway'));
 icon.setAttribute('aria-hidden','true');
 const busy=['queued','running'].includes(g.state);
 const labels={new:'Не настроен',queued:'В очереди',running:'Выполняется',checked:'SSH проверен',ready:'Применён',failed:'Ошибка'};
 name.append(node('h3','',g.name),node('p','muted small',`${g.hostname} → Keenetic ${g.router_ip}`));
 head.append(icon,name,statusTag(labels[g.state]||g.state,busy?'progress':g.state==='failed'?'warning':g.state==='ready'?'positive':''));
 card.append(head);
 if(g.applied_at)card.append(node('p','small muted',`Применено ${dateLabel(g.applied_at)} · ${g.applied_xray_id?'Xray':'AmneziaWG'} · ${g.applied_server_name}`));
 const sections=node('div','protocols');
 sections.append(gatewayAwg(g,current,vpn,busy),gatewayXray(g,xray,busy));
 card.append(sections);
 if(g.error){
  const errors={gateway_dns_failed:'DNS через VPN недоступен.',gateway_https_failed:'DNS работает, но HTTPS через VPN недоступен.',gateway_egress_failed:'Нет выхода в интернет через VPN.',runtime_start_failed:'Контейнер шлюза не запустился.',gateway_xray_not_ready:'Сервер Xray не подтвердил доступ для шлюза. Проверьте его состояние.'};
  card.append(node('p','form-error',errors[g.error]||g.error));
 }
 const tools=node('div','card-actions');
 const download=node('a','button secondary','Профиль для Keenetic');
 download.href=`/api/admin/gateways/${g.id}/keenetic.conf`;
 const check=actionButton('Проверить SSH',()=>gatewayAction(g,'check'));
 check.disabled=busy;
 tools.append(download,check);
 card.append(tools,disclosure(`SSH · ${g.ssh_user}@${g.hostname}:${g.ssh_port}`,node('code','',g.host_key_fingerprint)));
 return card;
}
function gatewayAwg(g,current,vpn,busy){
 const active=!!g.applied_profile_id,ready=current?.state==='ready';
 const moved=current&&vpn.available&&current.server_id!==vpn.server_id;
 const applying=busy&&g.kind==='deploy'&&g.desired_profile_id;
 const pending=current?.state==='pending'&&!moved;
 const [label,tone]=applying?['Применение…','progress']:moved?['Перевыпустите','warning']:current?.needs_attention?['Проверьте VPS','warning']:
  pending?['Выпуск…','progress']:current?.state==='archived'?['Архив']:
  active&&ready&&current.id===g.applied_profile_id?['На VM','positive']:ready?['Профиль готов']:['Без профиля'];
 const {box,info,controls}=protocolSection('AmneziaWG',label,tone);
 if(current)info.append(node('p','small',`${current.server_name} · v${current.revision}`));
 if(!current||moved)info.append(node('p','muted small',vpn.available?`Основной · ${vpn.server_name}`:'Нет основного сервера AWG'));
 if(current?.update_required)info.append(node('p','small warning','Обновите профиль на VM.'));
 if(ready){
  const deploy=actionButton(active?'Применить на VM':'Включить AmneziaWG',()=>gatewayAction(g,'deploy'),active&&!current.update_required&&current.id===g.applied_profile_id?'secondary':'primary');
  deploy.disabled=busy;
  controls.append(deploy);
 }
 if(vpn.available&&!pending){
  const issue=actionButton(current?'Перевыпустить':'Выпустить профиль',async()=>{
   if(current&&!confirm(`Выпустить профиль на «${vpn.server_name}» и отозвать старый?${active?' До применения на VM соединение прервётся.':''}`))return;
   await api(`/api/devices/${g.device_id}/profiles`,{method:'POST'});
   await loadGateways();
   notify('Профиль выпускается на VPS');
  },!ready||moved?'primary':'secondary');
  issue.disabled=busy;
  controls.append(issue);
 }
 return box;
}
function gatewayXray(g,nodes,busy){
 const services=nodes.filter(n=>n.published&&n.applied>0);
 const applying=busy&&g.kind==='deploy'&&g.desired_xray_id;
 const active=g.applied_xray_id;
 const [label,tone]=applying?['Применение…','progress']:active?['На VM','positive']:['Не используется'];
 const {box,info,controls}=protocolSection('Xray',label,tone);
 if(!services.length){
  info.append(node('p','muted small','Нет опубликованных серверов Xray'));
  return box;
 }
 const select=node('select');
 select.setAttribute('aria-label',`Сервер Xray · ${g.name}`);
 const preferred=applying||gatewayChoices.get(g.id)||(g.state==='failed'&&g.desired_xray_id)||active;
 for(const n of services){
  const transport=n.transport==='xhttp'?'XHTTP':'REALITY';
  select.append(new Option(`${n.name} · ${transport}`,n.id));
 }
 if(services.some(n=>n.id===preferred))select.value=preferred;
 select.disabled=busy;
 const deploy=actionButton('',()=>gatewayAction(g,'deploy',select.value));
 const update=()=>{
  const selected=services.find(n=>n.id===select.value);
  const same=active===selected.id;
  deploy.disabled=busy||!!selected.error||selected.applied!==selected.revision;
  deploy.textContent=selected.error?'Ошибка на VPS':selected.applied!==selected.revision?'Настройка VPS…':same?'Применить на VM':'Включить Xray';
  deploy.classList.toggle('primary',!same);
  deploy.classList.toggle('secondary',same);
 };
 select.addEventListener('change',()=>{gatewayChoices.set(g.id,select.value);update();});
 update();
 info.append(select);
 controls.append(deploy);
 return box;
}
async function gatewayAction(g,action,server){
 const changing=g.applied_at&&action==='deploy'&&(g.applied_xray_id||'')!==(server||'');
 if(changing&&!confirm(`Переключить «${g.name}» на ${server?'Xray':'AmneziaWG'}? Связь кратко прервётся. Профиль Keenetic сохранится.`))return;
 await api(`/api/admin/gateways/${g.id}/${action}`,{method:'POST',body:server?JSON.stringify({xray_server_id:server}):undefined});
 gatewayChoices.delete(g.id);
 await loadGateways();
 notify('Задание поставлено в очередь');
}
function gatewayAuth(){
 const form=$('#gateway-form');for(const label of $$('[data-gateway-auth]',form)){const active=label.dataset.gatewayAuth===form.elements.ssh_auth_method.value;label.hidden=!active;const field=$('input,select,textarea',label);field.disabled=!active;field.required=active;if(!active&&field.tagName!=='SELECT')field.value='';}
 const manual=form.elements.host_key_policy.value==='manual';$('#gateway-fingerprint').hidden=!manual;form.elements.host_key_fingerprint.disabled=!manual;form.elements.host_key_fingerprint.required=manual;if(!manual)form.elements.host_key_fingerprint.value='';
}
$('#gateway-form').elements.ssh_auth_method.addEventListener('change',gatewayAuth);
$('#gateway-form').elements.host_key_policy.addEventListener('change',gatewayAuth);
bindForm('gateway',async form=>{const data=Object.fromEntries(new FormData(form));data.ssh_port=Number(data.ssh_port);await api('/api/admin/gateways',{method:'POST',body:JSON.stringify(data)});$('#gateway-dialog').close();form.reset();gatewayAuth();await loadGateways();notify('Шлюз и его устройство добавлены');});
