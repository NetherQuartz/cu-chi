'use strict';
let countries=[], trafficSequence=0, trafficUpdated=0, trafficQuery='';
const hostPeriods=new Map();
const regionNames = typeof Intl.DisplayNames==='function'?new Intl.DisplayNames(['ru'],{type:'region'}):null;
const countryName=code=>code?(regionNames?.of(code)||countries.find(c=>c.code===code)?.name||code):'';
function locationLabel(server){
 const el=node('p','server-location small');
 if(server.country_code&&countries.some(c=>c.code===server.country_code)){const img=node('img','country-flag');img.src=`/flags/${server.country_code.toLowerCase()}.svg`;img.alt='';el.append(img,node('span','',countryName(server.country_code)));}
 if(server.city)el.append(node('span','',server.city));
 if(!server.country_code&&!server.city)el.append(node('span','muted','Местоположение не указано'));
 return el;
}
async function loadCountries(){
 countries=await api('/countries.json');
 countries.sort((a,b)=>countryName(a.code).localeCompare(countryName(b.code),'ru'));
}
function fillServerCountries(select,current){
 const remaining=new Map(countries.map(c=>[c.code,countryName(c.code)]));
 // Keep the existing location on edit even if the country list failed to load.
 if(current&&!remaining.has(current))remaining.set(current,countryName(current));
 const recent=node('optgroup');
 recent.label='Недавние';
 for(const {country_code:code} of [...state.servers].sort((a,b)=>Date.parse(b.created_at)-Date.parse(a.created_at))){
  if(!remaining.has(code))continue;
  recent.append(new Option(remaining.get(code),code));
  remaining.delete(code);
  if(recent.childElementCount===5)break;
 }
 select.replaceChildren(select.options[0]);
 let rest=select;
 if(recent.childElementCount){
  rest=node('optgroup');
  rest.label='Остальные страны';
  select.append(recent,rest);
 }
 for(const [code,name] of remaining)rest.append(new Option(name,code));
}
const byteUnits=['Б','КиБ','МиБ','ГиБ','ТиБ'];
const countFormatter=new Intl.NumberFormat('ru-RU',{maximumFractionDigits:2});
function byteScale(n){
 let i=0;
 while(n>=1024&&i<byteUnits.length-1){n/=1024;i++;}
 return i;
}
function bytes(n){
 if(!Number.isFinite(n))return '—';
 const unit=byteScale(n);
 return countFormatter.format(n/1024**unit)+' '+byteUnits[unit];
}
function dateLabel(v){return v?new Date(v).toLocaleString('ru-RU'):'Ещё не было';}
function fresh(v){return !!v&&Date.now()-new Date(v).getTime()<180000;}
function serviceStatus(s){return healthLabel(s.id);}
function svgNode(tag,attrs={}){const e=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,String(v));return e;}

const hostIssues={
 collection_failed:'Не удалось получить данные по SSH',
 ssh_connect_failed:'Нет соединения с SSH-портом',
 ssh_handshake_failed:'Не удалось установить сеанс SSH',
 monitor_timeout:'Проверка VPS не завершилась за 25 секунд',
 docker_unavailable:'SSH отвечает, но Docker недоступен',
 memory_pressure:'Процессы на VPS ждут освобождения оперативной памяти',
 host_key_mismatch:'Ключ SSH не совпадает',
 credentials_unavailable:'Данные для входа недоступны',
 xray_stopped:'Не запущен контейнер Xray',
 site_stopped:'Не запущен контейнер сайта',
 outbound_unverified:'Не удалось подтвердить работу WireGuard на выходном сервере',
 net_dns:'Не удалось подтвердить адрес VPS через DNS',
 net_site:'Сайт VPS не прошёл проверку HTTPS',
 net_ssh_only:'Не удалось получить данные по SSH',
 net_network:'Контрольный сайт тоже не прошёл проверку',
 net_unreachable:'Не прошли проверки SSH и HTTPS',
 net_server:'Ошибка проверки VPS',
 net_unknown:'Причина сбоя пока неизвестна',
 unobserved:'Нет измерений'
};
// The site probe goes to the configured IP. A valid response can coexist
// with a stale DNS record. Neither result tests a user's VPN connection.
const dnsChecks={ok:'IP в DNS совпадает',mismatch:'DNS указывает на другой IP',error:'ошибка DNS'};
const siteChecks={
 ok:'HTTPS отвечает',tcp:'нет соединения с портом HTTPS',tls:'ошибка TLS на сайте VPS',
 http:'ошибка HTTP на сайте VPS',content:'HTTPS отвечает, содержимое страницы отличается',invalid:'неверный адрес для проверки HTTPS'
};
const controlChecks={
 ok:'контрольный сайт отвечает',tcp:'нет соединения с контрольным сайтом',tls:'ошибка TLS на контрольном сайте',
 http:'ошибка HTTP на контрольном сайте',dns:'ошибка DNS контрольного сайта'
};
function probeSummary(r){
 if(!r?.site&&!r?.dns)return '';
 const site=r.site==='ok'&&r.dns!=='ok'?'HTTPS по IP отвечает':siteChecks[r.site];
 return ['С NAS',dnsChecks[r.dns],site,controlChecks[r.control]].filter(Boolean).join(' · ');
}
function hostProblem(issue,r){
 const original=issue.startsWith('net_')&&hostIssues[r?.ssh];
 return original||hostIssues[issue]||'Сбой проверки';
}
const axisClock=new Intl.DateTimeFormat('ru-RU',{hour:'2-digit',minute:'2-digit'});
const axisDay=new Intl.DateTimeFormat('ru-RU',{day:'2-digit',month:'2-digit'});
const shortTime=t=>`${axisDay.format(t)} ${axisClock.format(t)}`;
const measurePercent=(used,total)=>total>0?100*used/total:null;
const percentText=v=>Number.isFinite(v)?v.toFixed(1).replace('.',',')+'%':'—';
const speedText=v=>Number.isFinite(v)?bytes(v)+'/с':'—';

// Explicit failures start at the first failed observation. A missing poll is
// unknown. It never means either a working server or a confirmed outage.
function hostWindows(points,end,compressed=false){
 const windows=[];
 let last,active;
 function change(at,issue,r){
  const detail=issue?probeSummary(r):'';
  const reason=issue?hostProblem(issue,r):'';
  if(active&&active.issue===issue&&active.reason===reason&&active.detail===detail)return;
  if(active)active.end=at;
  active=null;
  if(issue){
   active={start:at,end,issue,reason,detail};
   windows.push(active);
  }
 }
 for(const p of points){
  const at=Date.parse(p.at);
  if(!compressed&&at-last>180000)change(last+60000,'unobserved');
  change(at,p.issue,p.reachability);
  last=at;
 }
 if(end-last>180000)change(last+60000,'unobserved');
 if(active)active.open=true;
 return windows;
}
function eventLog(windows){
 const list=node('div','host-events');
 if(!windows.length)return list;
 const events=windows.slice().reverse();
 const row=w=>{
  const line=node('p','host-event'+(w.issue==='unobserved'?' unknown':''));
  const time=`${dateLabel(w.start)} — ${w.open?'сейчас':dateLabel(w.end)}`;
  line.append(node('span','',w.reason),node('time','',time));
  if(w.detail)line.append(node('span','host-probe',w.detail));
  return line;
 };
 list.append(row(events[0]));
 if(events.length>1){
  const rest=node('details');
  rest.append(node('summary','',`Ещё события за период (${events.length-1})`));
  rest.addEventListener('toggle',()=>{
   if(rest.open&&rest.childElementCount===1){
    const body=node('div','host-event-list');
    for(const w of events.slice(1))body.append(row(w));
    rest.append(body);
   }
  });
  list.append(rest);
 }
 return list;
}
function windowNote(w){
 return w?[w.reason,w.detail].filter(Boolean).join(' · '):'';
}

function chart({points,series,start,end,interval,label,format=bytes,windows=[]}){
 const box=node('div','chart-box');
 const span=Math.max(end-start,1);
 const x=t=>Math.max(0,Math.min(1000,1000*(t-start)/span));
 const samples=points.map(p=>({
  at:Date.parse(p.at),partial:!!p.gaps,
  values:series.map(s=>p.missing?null:s.value(p))
 }));
 let peak=0,hasValues=false;
 for(const p of samples)for(const v of p.values)if(Number.isFinite(v)){peak=Math.max(v,peak);hasValues=true;}
 if(!hasValues&&!windows.length){
  box.append(node('p','small muted','Нет полных измерений за этот период'));
  return box;
 }
 // One scale per axis keeps the top, midpoint and baseline comparable.
 const unit=byteScale(peak),scale=1024**unit;
 const step=10**Math.floor(Math.log10(Math.max(1,peak/scale)))/10;
 const max=format===percentText?100:Math.max(2,Math.ceil(peak/(step*scale))*step*scale);
 const tickLabel=value=>format===percentText?value+'%':countFormatter.format(value/scale)+' '+byteUnits[unit]+(format===speedText?'/с':'');
 const y=v=>140-140*v/max;
 const graph=node('div','plot-grid'),values=node('div','plot-values');
 for(const tick of [max,max/2,0])values.append(node('span','',tickLabel(tick)));
 const area=node('div','plot-area'),svg=svgNode('svg',{viewBox:'0 0 1000 140',preserveAspectRatio:'none','aria-hidden':true});
 const ticks=node('div','plot-ticks');
 for(let i=0;i<=4;i++){
  const at=start+span*i/4;
  const tick=node('span','',span>=2*86400000?axisDay.format(at):axisClock.format(at));
  if(span<2*86400000&&axisDay.format(start)!==axisDay.format(end)&&(i===0||i===4))tick.append(node('small','',axisDay.format(at)));
  ticks.append(tick);
  svg.append(svgNode('line',{x1:i*250,x2:i*250,y1:0,y2:140,class:'plot-rule'}));
 }
 for(const level of [0,70,140])svg.append(svgNode('line',{x1:0,x2:1000,y1:level,y2:level,class:'plot-rule'}));
 function band(from,to,className){
  svg.append(svgNode('rect',{x:x(from),y:0,width:Math.max(3,x(to)-x(from)),height:140,class:className}));
 }
 let missingBuckets=false;
 if(format===bytes){
  for(let i=0;i<samples.length;i++){
   const from=samples[i].at+interval,to=samples[i+1]?.at||end;
   if(to-from>interval*.9){
    missingBuckets=true;
    band(from,to,'plot-unobserved');
   }
  }
 }
 for(const p of samples)if(p.partial)band(p.at,p.at+interval,'plot-partial');
 for(const w of windows)band(w.start,w.end,w.issue==='unobserved'?'plot-unobserved':'plot-failed');
 for(let i=0;i<series.length;i++){
  let path='',prev;
  for(const p of samples){
   const v=p.values[i];
   if(!Number.isFinite(v)){prev=null;continue;}
   const cx=x(p.at),cy=y(v);
   const broken=!prev||p.at-prev.at>interval*1.6;
   // A tiny line with a round cap keeps isolated observations visible without
   // creating thousands of SVG elements for a day of host metrics.
   path+=`${broken?'M':'L'}${cx.toFixed(2)},${cy.toFixed(2)}${broken?'h.01':''} `;
   prev=p;
  }
  svg.append(svgNode('path',{d:path,class:'series-'+i,'stroke-linecap':'round','stroke-linejoin':'round'}));
 }
 const cursor=svgNode('line',{y1:0,y2:140,class:'plot-cursor'});
 svg.append(cursor);
 area.append(svg);
 graph.append(values,area,ticks);
 const legend=node('div','chart-legend');
 const labels=series.map((s,i)=>node('span','legend-'+i,s.name));
 legend.append(...labels);
 if(windows.some(w=>w.issue!=='unobserved'))legend.append(node('span','legend-failed','Сбой проверки'));
 if(missingBuckets||windows.some(w=>w.issue==='unobserved'))legend.append(node('span','legend-missing','Нет измерений'));
 if(samples.some(p=>p.partial)){
  const detail=node('details','legend-partial');
  detail.append(node('summary','','Неполный интервал'),node('p','small muted','Часть трафика не удалось посчитать. Так бывает при первом замере, после сброса счётчиков или пропуска проверки. Сам по себе пропуск не означает, что VPN отключался.'));
  legend.append(detail);
 }
 const readout=node('div','plot-readout');
 box.append(legend,graph,readout);
 if(!samples.length){
  readout.textContent='Измерений трафика пока нет';
  return box;
 }
 area.tabIndex=0;
 area.setAttribute('role','slider');
 area.setAttribute('aria-label',label);
 area.setAttribute('aria-valuemin','0');
 area.setAttribute('aria-valuemax',String(samples.length-1));
 let selected=-1,showingGap=false;
 function show(index){
  showingGap=false;
  selected=Math.max(0,Math.min(samples.length-1,index));
  const p=samples[selected];
  const pos=x(p.at);
  cursor.setAttribute('x1',pos);
  cursor.setAttribute('x2',pos);
  const moment=format===bytes&&interval>60000?shortTime(Math.max(start,p.at))+' – '+shortTime(Math.min(end,p.at+interval)):dateLabel(p.at);
  readout.replaceChildren(node('time','',moment));
  const summary=[moment];
  p.values.forEach((v,i)=>{
   const text=series[i].name+' '+format(v);
   readout.append(node('span','legend-'+i,text));
   summary.push(text);
  });
  const issue=windows.find(w=>w.start<=p.at&&w.end>p.at);
  const note=issue?windowNote(issue):p.partial?'Неполный интервал':'';
  if(note){readout.append(node('span','',note));summary.push(note);}
  area.setAttribute('aria-valuenow',String(selected));
  area.setAttribute('aria-valuetext',summary.join(', '));
 }
 function pointAt(e){
  const r=area.getBoundingClientRect();
  const t=start+span*(e.clientX-r.left)/r.width;
  let index=0;
  while(index+1<samples.length&&t>(samples[index].at+samples[index+1].at)/2)index++;
  if(Math.abs(t-samples[index].at)>interval){
   const issue=windows.find(w=>w.start<=t&&w.end>t);
   const note=windowNote(issue)||'Нет измерений';
   cursor.setAttribute('x1',x(t));
   cursor.setAttribute('x2',x(t));
   readout.replaceChildren(node('time','',dateLabel(t)),node('span','',note));
   selected=index;
   showingGap=true;
   area.setAttribute('aria-valuenow',String(index));
   area.setAttribute('aria-valuetext',dateLabel(t)+' '+note);
  }else if(showingGap||index!==selected)show(index);
 }
 area.addEventListener('pointermove',pointAt);
 area.addEventListener('pointerdown',pointAt);
 area.addEventListener('keydown',e=>{
  const to={ArrowLeft:selected-1,ArrowRight:selected+1,ArrowUp:selected+1,ArrowDown:selected-1,Home:0,End:samples.length-1}[e.key];
  if(to!==undefined){e.preventDefault();show(to);}
 });
 show(samples.length-1);
 return box;
}
function statCard(label,value,note){
 const el=node('div','stat');
 el.append(node('span','',label),node('strong','',value));
 if(note)el.append(node('small','',note));
 return el;
}

function hostHistory(server,stamp){
 // The inventory is redrawn on changes to any server. Keep open charts in
 // place, including the keyboard cursor, and fetch only for new samples.
 const card=[...$('#servers').children].find(el=>el.dataset.key===server.id);
 const prior=card?.querySelector('.host-history[open]');
 if(prior){
  const focus=document.activeElement;
  if(prior.contains(focus))queueMicrotask(()=>focus.focus({preventScroll:true}));
  prior.dispatchEvent(new CustomEvent('host-sample',{detail:stamp}));
  return prior;
 }
 const details=node('details','host-history'),tools=node('div','history-tools');
 const select=node('select'),update=node('button','text-button','Обновить');
 select.setAttribute('aria-label','Период графиков сервера');
 for(const [value,name] of [['hour','Час'],['day','Сутки']]){
  const o=node('option','',name);
  o.value=value;
  select.append(o);
 }
 select.value=hostPeriods.get(server.id)||'day';
 const plots=node('div','resource-plots');
 tools.append(select,update);
 details.append(node('summary','','Графики и история проверок'),tools,plots);
 let requestID=0;
 const refresh=async(quiet=false)=>{
  hostPeriods.set(server.id,select.value);
  const ticket=++requestID;
  update.disabled=true;
  if(!quiet)plots.replaceChildren(node('p','small muted','Загрузка…'));
  try{
   const points=await api(`/api/admin/servers/${server.id}/history?period=${select.value}`);
   if(ticket!==requestID)return;
   const end=Date.now(),start=end-(select.value==='day'?24:1)*3600000;
   const windows=hostWindows(points,end);
   plots.replaceChildren(eventLog(windows));
   if(!points.length){plots.append(node('p','small muted','Нет опросов за этот период'));return;}
   const graphs=[
    ['Сеть VPS',speedText,[{name:'↓ Входящий',value:p=>p.receive_rate},{name:'↑ Исходящий',value:p=>p.send_rate}]],
    ['Загрузка процессора',percentText,[{name:'CPU',value:p=>p.cpu_percent}]],
    ['Память и диск',percentText,[{name:'RAM',value:p=>measurePercent(p.memory_used,p.memory_total)},{name:'Диск',value:p=>measurePercent(p.disk_used,p.disk_total)}]]
   ];
   for(const [label,format,series] of graphs){
    const panel=node('div','metric-panel');
    panel.append(node('h4','',label),chart({points,series,start,end,interval:60000,label,format,windows}));
    plots.append(panel);
   }
  }catch(e){if(ticket===requestID)plots.replaceChildren(node('p','form-error',e.message));}
  finally{if(ticket===requestID)update.disabled=false;}
 };
 details.addEventListener('toggle',()=>{if(details.open)refresh();});
 details.addEventListener('host-sample',event=>{
  if(stamp===event.detail||details.querySelector('.plot-area:focus,details[open]'))return;
  stamp=event.detail;
  refresh(true);
 });
 select.addEventListener('change',()=>refresh());
 update.addEventListener('click',()=>refresh());
 return details;
}
const warpResults={
 ok:'Выход подтверждён',
 partial:'Часть сайтов недоступна',
 data:'Не удалось подтвердить выход',
 off:'Контрольный запрос прошёл без WARP',
 configuration:'Не удалось выполнить проверку с текущими настройками',
 management:'Не удалось провести проверку по SSH',
 host_key_mismatch:'Ключ SSH не совпадает',
 skipped:'Проверка пропущена'
};
const warpCauses={
 dns:'Сбой DNS',transport:'Туннель не отвечает',trace:'Cloudflare не подтвердил выход через WARP',
 off:warpResults.off,services:'Часть сайтов недоступна',uncertain:'Причина сбоя неясна'
};
function warpProbeLabel(check){
 let label=warpResults[check.result]||'Нет результата проверки';
 if(check.incident_id&&check.result==='ok')label='Проверка прошла, ждём повторного подтверждения';
 if(check.tested===3){
  if(check.result==='data')label='Cloudflare не подтвердил выход через WARP';
  const cause=check.diagnostics?.cause;
  if(check.result==='partial')label=warpCauses[cause]||label;
  if(check.result==='data'&&cause==='transport')label=warpCauses.transport;
  if(check.result==='data'&&['dns','services'].includes(cause))label=warpCauses[cause]+' · '+label;
  label+=` · Внешние проверки ${check.passed} из 3`;
 }
 return label;
}
function warpStatus(protocol,check){
 const service=protocol==='awg'?'AmneziaWG':'Xray';
 const line=node('span','warp-status',`WARP · ${service} · `);
 if(check?.protocol===protocol&&reconnectingWarp(check)){
  line.append(warpSteps[check.reconnect_state]);
  return line;
 }
 if(check?.protocol===protocol&&check.reconnect_state==='failed'&&!(Date.parse(check.checked_at)>=Date.parse(check.reconnect_at))){
  line.classList.add('host-warning');
  line.append(warpSteps.failed);
  if(check.reconnect_error)line.append(' · '+(warpResults[check.reconnect_error]||'Проверьте сервер'));
  if(check.reconnect_at)line.append(' · '+dateLabel(check.reconnect_at));
  return line;
 }
 if(check?.protocol!==protocol||!check.checked_at){
  line.append('Проверок пока нет');
  return line;
 }
 const stale=Date.now()-Date.parse(check.checked_at)>15*60*1000;
 const label=stale?'Нет свежей проверки':warpProbeLabel(check);
 if(stale||check.incident_id||check.reconnect_state==='failed'||(check.result&&check.result!=='ok'&&check.result!=='skipped'))line.classList.add('host-warning');
 const when=node('time','',dateLabel(check.checked_at));
 when.dateTime=check.checked_at;
 line.append(label+' · ',when);
 return line;
}
function outboundStatus(service,check){
 const line=node('span','outbound-status',service+' · ');
 if(!check?.checked_at){
  line.append('Ожидаем проверку выхода');
  return line;
 }
 const when=node('time','',dateLabel(check.checked_at));
 when.dateTime=check.checked_at;
 const stale=Date.now()-Date.parse(check.checked_at)>15*60*1000;
 const labels={
  ok:'Выход через свой сервер подтверждён',
  data:'Выход через свой сервер не подтверждён',
  configuration:'Ошибка настройки выхода',
  management:'Не удалось проверить выход по SSH',
  host_key_mismatch:'Ключ SSH не совпадает'
 };
 if(stale||check.result!=='ok')line.classList.add('host-warning');
 line.append(stale?'Нет свежей проверки выхода':labels[check.result]||'Нет результата проверки',' · ',when);
 return line;
}
function serverMonitoring(server){
 const root=node('section','monitoring');
 const m=state.monitors.find(x=>x.server_id===server.id),v=m?.latest;
 const xray=state.xrayNodes?.find(n=>n.id===server.id&&n.applied);
 const health=state.health?.find(h=>h.server_id===server.id),maintenance=health?.maintenance_until;
 const status=node('div','host-status');
 root.append(status);
 if(!server.deleted_at){
  if(maintenance&&Date.parse(maintenance)>Date.now())status.append(node('span','',`Обслуживание до ${dateLabel(maintenance)}`));
  else{
   const awgWarp=adminView()&&server.endpoint&&server.applied_egress_mode==='warp';
   if(awgWarp)status.append(warpStatus('awg',health?.warp));
   else if(adminView()&&server.endpoint&&server.applied_egress_mode==='outbound')status.append(outboundStatus('AmneziaWG',server.outbound_health));
   else if(server.endpoint)status.append(node('span','',healthLabel(server.id)));
   if(adminView()&&xray?.transport==='xhttp'&&xray.applied_egress_mode==='warp')status.append(warpStatus('xhttp',health?.warp));
   if(adminView()&&xray?.applied_egress_mode==='outbound')status.append(outboundStatus('Xray',xray.outbound_health));
  }
 }
 if(!m?.attempted_at&&!v){
  status.append(node('span','muted','Ожидаем первое измерение'));
  return root;
 }
 const stale=!!server.deleted_at||!fresh(m.succeeded_at)||Date.parse(m.attempted_at)>Date.parse(m.succeeded_at);
 const probe=server.deleted_at?'':probeSummary(m.reachability);
 if(m.error&&!server.deleted_at){
  const when=m.failed_since?' · Сбои с '+dateLabel(m.failed_since):probe?'':' · '+dateLabel(m.attempted_at);
  status.append(node('span','host-warning',hostProblem(m.error,m.reachability)+when));
 }
 if(probe)status.append(node('span','host-probe',probe+' · '+dateLabel(m.attempted_at)));
 if(v){
  if(stale){
   status.append(node('span','',`Последние данные VPS · ${dateLabel(m.succeeded_at)}`));
  }else{
   const labels=['SSH отвечает'];
   if(m.incident&&!m.error)labels.push('ждём повторной проверки');
   if(server.endpoint)labels.push(v.tunnel?'интерфейс AWG поднят':'нет интерфейса AWG');
   if(server.outbound?.applied_at&&!m.error){
    const confirmed=v.outbound_listener===true&&Date.parse(m.succeeded_at)>=Date.parse(server.outbound.applied_at);
    labels.push(confirmed?'WireGuard слушает UDP/'+server.outbound.port:'Ожидаем проверку WireGuard');
   }
   if(xray&&v.xray)labels.push(xray.transport==='xhttp'&&v.site?'контейнеры Xray и сайта запущены':'контейнер Xray запущен');
   if(xray&&v.xray_rss)labels.push('RAM · Xray '+bytes(v.xray_rss)+(xray.transport==='xhttp'&&v.caddy_rss?' · Caddy '+bytes(v.caddy_rss):''));
   if(!probe)labels.push(dateLabel(m.succeeded_at));
   status.append(node('span','',labels.join(' · ')));
  }
  if(!stale){
   const metrics=node('div','metric-grid');
   metrics.append(
    statCard('↑ Исходящий',speedText(v.send_rate),`${bytes(v.tx)} с запуска ${v.interface}`),
    statCard('↓ Входящий',speedText(v.receive_rate),`${bytes(v.rx)} с запуска ${v.interface}`),
    statCard('CPU',percentText(v.cpu_percent),`Ядер · ${v.cores}`),
    statCard('RAM',percentText(measurePercent(v.memory_used,v.memory_total)),`${bytes(v.memory_used)} / ${bytes(v.memory_total)}`),
    statCard('Диск',percentText(measurePercent(v.disk_used,v.disk_total)),`${bytes(v.disk_used)} / ${bytes(v.disk_total)}`)
   );
   root.append(metrics);
  }
 }
 root.append(hostHistory(server,m.attempted_at));
 return root;
}

function fillTrafficSelect(id,rows,key,label,empty){
 const select=$(id),old=select.value,oldLabel=select.selectedOptions[0]?.textContent;
 const first=node('option','',empty);
 first.value='';
 select.replaceChildren(first);
 const unique=new Map(rows.map(r=>[r[key],r[label]]));
 if(old&&!unique.has(old))unique.set(old,oldLabel||'Без измерений');
 for(const [value,text] of [...unique].sort((a,b)=>a[1].localeCompare(b[1],'ru'))){
  const o=node('option','',text);
  o.value=value;
  select.append(o);
 }
 select.value=old;
}
let trafficCatalog=[];
function fillTrafficDevices(){
 const user=$('#traffic-user').value;
 const devices=user?trafficCatalog.filter(r=>r.user_id===user):trafficCatalog;
 fillTrafficSelect('#traffic-device',devices,'device_id','device_name','Все');
}
function trafficOptions(rows){
 trafficCatalog=rows;
 fillTrafficSelect('#traffic-user',rows,'user_id','username','Все');
 fillTrafficDevices();
 fillTrafficSelect('#traffic-server',rows,'server_id','server_name','Все');
}
async function openDeviceTraffic(id){
 $('#traffic-user').value='';
 fillTrafficDevices();
 const select=$('#traffic-device');
 if(![...select.options].some(o=>o.value===id)){
  const device=state.devices.find(d=>d.id===id);
  const o=node('option','',device?.name||'Устройство без измерений');
  o.value=id;
  select.append(o);
 }
 select.value=id;
 $('#traffic-server').value='';
 $('#traffic-group').value='pairs';
 await changeView('traffic');
}
function trafficGroups(rows,group){
 const groups=new Map();
 for(const r of rows){
  const key=group==='users'?r.user_id:group==='devices'?r.device_id:r.device_id+'/'+r.server_id;
  if(!groups.has(key)){
   groups.set(key,{...r,upload:0,download:0,rateUp:0,rateDown:0,rateCount:0,pairCount:0,servers:new Map(),last_at:null,handshake:null});
  }
  const row=groups.get(key);
  row.upload+=r.upload;
  row.download+=r.download;
  row.pairCount++;
  if(r.upload_rate!=null&&r.download_rate!=null)row.rateCount++;
  row.rateUp+=r.upload_rate||0;
  row.rateDown+=r.download_rate||0;
  row.servers.set(r.server_id,r.server_name);
  if(!row.last_at||Date.parse(r.last_at)>Date.parse(row.last_at))row.last_at=r.last_at;
  if(r.handshake&&(!row.handshake||Date.parse(r.handshake)>Date.parse(row.handshake)))row.handshake=r.handshake;
 }
 return [...groups.values()].sort((a,b)=>(b.upload+b.download)-(a.upload+a.download));
}
const serverPlurals=new Intl.PluralRules('ru');
function trafficServerCell(r,group){
 const cell=node('td','traffic-servers');
 const n=r.servers.size;
 const label={one:'сервер',few:'сервера',many:'серверов'}[serverPlurals.select(n)];
 const list=node('div','traffic-server-list');
 for(const [id,title] of r.servers){
  const removed=n===1&&title.endsWith(' (удалён)');
  const link=node('button','text-button',removed?title.replace(/ \(удалён\)$/,''):title);
  link.title=title;
  link.addEventListener('click',()=>{
   $('#traffic-server').value=id;
   reloadTraffic();
  });
  list.append(link);
  if(removed)list.append(node('span','small muted','Удалён'));
 }
 if(n===1){
  cell.append(list);
  if(group==='pairs'&&(r.country_code||r.city))cell.append(locationLabel(r));
 }else{
  const details=node('details');
  details.append(node('summary','',n+' '+label),list);
  cell.append(details);
 }
 return cell;
}
function trafficTable(groups,group){
 if(!groups.length)return node('div','traffic-empty','Нет измерений по этим фильтрам');
 const table=node('table'),head=node('thead'),headRow=node('tr');
 const columns=[group==='users'?'Пользователь':'Устройство',group==='pairs'?'Сервер':'Серверы','За период','Скорость','Последняя связь'];
 for(const text of columns)headRow.append(node('th','',text));
 head.append(headRow);
 table.append(head);
 const body=node('tbody');
 for(const r of groups){
  const tr=node('tr'),name=node('td'),link=node('button','text-button',group==='users'?r.username:r.device_name);
  link.addEventListener('click',()=>{
   if(group==='users'){
    $('#traffic-user').value=r.user_id;
    $('#traffic-device').value='';
    fillTrafficDevices();
    $('#traffic-group').value='devices';
   }else{
    $('#traffic-device').value=r.device_id;
    $('#traffic-group').value='pairs';
   }
   reloadTraffic();
  });
  name.append(link);
  if(group!=='users')name.append(node('div','small muted',r.username));
  const sum=node('td'),rate=node('td'),last=node('td');
  for(const [arrow,value,speed] of [['↓',r.download,r.rateDown],['↑',r.upload,r.rateUp]]){
   sum.append(node('div','',arrow+' '+bytes(value)));
   if(r.rateCount)rate.append(node('div','',arrow+' '+speedText(speed)));
  }
  if(!r.rateCount)rate.textContent='—';
  else if(r.rateCount<r.pairCount)rate.append(node('div','small muted','По свежим данным'));
  if(r.handshake){
   const date=new Date(r.handshake);
   last.append(node('time','',date.toLocaleDateString('ru-RU')),node('div','',date.toLocaleTimeString('ru-RU')));
  }else last.textContent='Ещё не было';
  if(!fresh(r.last_at))last.append(node('div','small muted','Данные устарели'));
  tr.append(name,trafficServerCell(r,group),sum,rate,last);
  [...tr.cells].forEach((cell,i)=>{cell.dataset.label=columns[i];});
  body.append(tr);
 }
 table.append(body);
 return table;
}

let trafficOwner='', trafficCatalogAt=0;
async function loadTraffic(){
 const owner=state.me.user.id+'/'+state.me.user.role;
 if(owner!==trafficOwner){
  trafficOwner=owner;
  trafficQuery='';
  trafficCatalogAt=0;
  // Do not retain filters containing another account's names across logins.
  if($('#traffic-table').childElementCount){
   for(const id of ['user','device','server'])$('#traffic-'+id).value='';
   trafficOptions([]);
   for(const id of ['table','chart','note','summary'])$('#traffic-'+id).replaceChildren();
  }
 }
 const group=$('#traffic-group').value;
 const query=new URLSearchParams({period:$('#traffic-period').value,user_id:$('#traffic-user').value,device_id:$('#traffic-device').value,server_id:$('#traffic-server').value});
 const key=query.toString()+'/'+group;
 if(key===trafficQuery&&(Date.now()-trafficUpdated<30000||$('#traffic-table details[open]')||$('#traffic-view .plot-area:focus')))return;
 const sequence=++trafficSequence;
 const filtered=['user_id','device_id','server_id'].some(k=>query.get(k));
 const catalogNeeded=filtered&&Date.now()-trafficCatalogAt>=60000;
 const [data,catalog]=await Promise.all([api('/api/traffic?'+query),catalogNeeded?api('/api/traffic?period=hour'):null]);
 if(sequence!==trafficSequence||state.view!=='traffic')return;
 if(!filtered||catalog){
  trafficOptions((catalog||data).rows);
  trafficCatalogAt=Date.now();
 }
 trafficQuery=key;
 trafficUpdated=Date.now();
 let upload=0,download=0,total=0;
 for(const r of data.rows){
  upload+=r.upload;
  download+=r.download;
  total+=r.lifetime_upload+r.lifetime_download;
 }
 $('#traffic-summary').replaceChildren(
  statCard('↓ Получено',data.history.length?bytes(download):'—'),
  statCard('↑ Отправлено',data.history.length?bytes(upload):'—'),
  statCard('За всё время',data.rows.length?bytes(total):'—')
 );
 const end=Date.parse(data.until)||Date.now();
 const windows=hostWindows(data.checks||[],end,true);
 const bucket=data.bucket_seconds,period=bucket<3600?bucket/60+' мин':bucket===86400?'сутки':bucket/3600+' ч';
 const label='Трафик за '+period;
 // A counter reset on one peer should not hide all other measured traffic.
 const series=[{name:'↓ Получено',value:p=>p.gaps&&p.gaps===p.samples?null:p.download},{name:'↑ Отправлено',value:p=>p.gaps&&p.gaps===p.samples?null:p.upload}];
 $('#traffic-chart').replaceChildren(
  node('h4','',label),
  chart({points:data.history,series,start:Date.parse(data.since),end,interval:bucket*1000,label,windows}),
  eventLog(windows)
 );
 $('#traffic-table').replaceChildren(trafficTable(trafficGroups(data.rows,group),group));
 const last=data.rows.reduce((at,r)=>Math.max(at,Date.parse(r.last_at)),0);
 $('#traffic-note').textContent=last?'Последнее измерение · '+dateLabel(last):'';
}
function reloadTraffic(){
 trafficQuery='';
 loadTraffic().catch(e=>notify(e.message));
}
$('#traffic-user').addEventListener('change',()=>{
 $('#traffic-device').value='';
 fillTrafficDevices();
 reloadTraffic();
});
for(const id of ['device','server','period','group'])$('#traffic-'+id).addEventListener('change',reloadTraffic);
$('#traffic-reset').addEventListener('click',()=>{
 for(const id of ['user','device','server'])$('#traffic-'+id).value='';
 fillTrafficDevices();
 $('#traffic-group').value='devices';
 $('#traffic-period').value='day';
 reloadTraffic();
});
