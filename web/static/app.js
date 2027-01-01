'use strict';
const $=id=>document.getElementById(id);
let busy=false, latest=null;
let netRequest=0;
function scopeValue(){return $('scope').value==='manual'?$('manualIP').value.trim():$('scope').value}
function renderAccess(){
 const active=latest?.active===true, recording=active&&/^Recording: /m.test(latest?.output||'');
 $('startButton').disabled=busy||!latest||active||latest.raw||latest.archive;
 $('mark').disabled=busy||!recording;
 $('budget').disabled=busy||active||latest?.raw===true;
 $('stop').disabled=busy||!(active||latest?.raw);
 const downloadable=latest?.archive===true&&!busy;
 $('deleteArchive').disabled=!downloadable;
 $('download').classList.toggle('disabled',!downloadable);$('download').setAttribute('aria-disabled',String(!downloadable));
}
async function status(){
 try{const r=await fetch('/api/status',{cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);latest=await r.json();const s=latest.output||'';$('log').textContent=s;
 $('state').textContent=s.includes('Finalizing:')?'Упаковка':s.includes('Stopping:')?'Остановка':s.includes('Recording:')?'Запись активна':latest.archive?'Архив готов':latest.active?'Состояние требует проверки':'Остановлено';
 const raw=s.match(/Raw KiB: (\d+)/),ram=s.match(/Available RAM KiB: (\d+)/),old=s.match(/Oldest retained: (\S+)/);
 $('raw').textContent=raw?(Number(raw[1])/1024).toFixed(1)+' МиБ':'—';
 const budget=s.match(/^Budget KiB: (\d+)$/m),free=s.match(/^Free disk KiB: (\d+)$/m);
 const percent=budget&&raw?Math.round(Number(raw[1])*100/Number(budget[1])):0;
 $('storageProgress').value=Math.min(100,percent);
 $('storageNote').textContent=budget?percent+'% · лимит '+(Number(budget[1])/1024)+' МиБ':'Лимит исходных данных';
 $('diskFree').textContent=free?'Свободно на диске: '+(Number(free[1])/1048576).toFixed(2)+' ГиБ':'—';
 const reason=s.match(/^(?:Last stop reason|Stop reason): (\S+)$/m);
 const labels={MARKED_STORAGE_LIMIT:'Достигнут лимит записи',LOW_DISK:'Недостаточно места для записи и архива',LOW_MEMORY:'Недостаточно оперативной памяти',HIGH_CPU:'Высокая нагрузка на процессор',STOP_REQUEST:'Остановлено вручную',BOTH_CAPTURES_FAILED:'Захват пакетов не запустился',PRUNE_FAILED:'Не удалось очистить историю',MKDIR_FAILED:'Не удалось создать каталог записи',INTERRUPTED_BY_REBOOT:'Запись прервана перезагрузкой'};
 $('stopReason').textContent=reason&&(latest.archive||latest.raw)?'Причина остановки: '+(labels[reason[1]]||reason[1]):'';
 $('ram').textContent=ram?Math.round(Number(ram[1])/1024)+' МиБ':'—';
 $('oldest').textContent=old?old[1].slice(11,19):'—';
 const count=s.match(/^Incidents: (\d+)$/m),last=s.match(/^Last incident: (\S+)$/m);
 $('incidentCount').textContent=count?count[1]:'0';
 $('lastIncident').textContent=last?last[1].slice(11,19):'—';
 }catch(e){latest=null;$('storageNote').textContent='Лимит исходных данных';$('storageProgress').value=0;$('diskFree').textContent='—';$('stopReason').textContent='';$('incidentCount').textContent='—';$('lastIncident').textContent='—';$('state').textContent='Нет связи';$('log').textContent=String(e)}finally{renderAccess()}
}
async function connections(){
 try{const r=await fetch('/api/connections',{cache:'no-store'});if(!r.ok)return;const j=await r.json();$('connections').replaceChildren();$('connectionTime').textContent=j?.time||'—';
 for(const c of (j?.connections||[]).slice(0,200)){const m=c.metadata||{},tr=document.createElement('tr');for(const v of [m.sourceIP||'—',m.host||m.destinationIP||'—',(c.chains||[]).join(' → '),(Number(c.download||0)/1e6).toFixed(2)+' МБ']){const td=document.createElement('td');td.textContent=v;tr.append(td)}$('connections').append(tr)}
 $('connectionNote').textContent=j?'Последний сохранённый снимок · до 200 соединений в интерфейсе.':'Снимок Mihomo недоступен. Системные данные остаются в архиве.';
 }catch(e){$('connectionNote').textContent='Не удалось получить снимок.'}
}
async function act(action,extra={}){
 if(busy)return;busy=true;renderAccess();$('message').textContent='Выполняется…';
 try{const r=await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json','X-KND-Action':'1'},body:JSON.stringify({action,...extra})});const j=await r.json();$('message').textContent=j.output||j.error||'Ошибка';}catch(e){$('message').textContent=String(e)}
 finally{busy=false;await status();await connections()}
}
$('start').addEventListener('submit',e=>{e.preventDefault();act('start',{scope:scopeValue(),depth:Number($('depth').value),budget:Number($('budget').value),lan:$('lan').value.trim()||'auto',wan:$('wan').value.trim()||'auto',pcap:$('pcap').checked})});
for(const k of ['mark','stop'])$(k).addEventListener('click',()=>act(k));
$('download').addEventListener('click',e=>{if($('download').getAttribute('aria-disabled')==='true')e.preventDefault()});
$('deleteArchive').addEventListener('click',()=>{if(confirm('Архив уже скачан? Удалить его с маршрутизатора без возможности восстановления?'))act('delete-archive')});
async function refreshDevices(){
 $('refreshDevices').disabled=true;
 try{
  const r=await fetch('/api/devices',{cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);const j=await r.json();
  const old=$('scope').value;const sel=$('scope');sel.replaceChildren(new Option('Вся сеть','all'));
  for(const d of j.devices||[]){const caption=d.name?d.name+' — '+d.ip:d.ip;sel.append(new Option(caption,d.ip))}
  sel.append(new Option('Ввести IPv4 вручную','manual'));
  if([...sel.options].some(o=>o.value===old))sel.value=old;
  else if(old!=='all'&&old!=='manual'){sel.value='manual';$('manualIP').value=old}
  $('deviceNote').textContent=(j.devices||[]).length?'Обнаружено устройств: '+j.devices.length+' · '+j.source:'Устройства не обнаружены. Можно ввести IPv4 вручную.';
 }catch(e){$('deviceNote').textContent='Список недоступен. Можно ввести IPv4 вручную.'}
 finally{$('refreshDevices').disabled=false;scopeChanged()}
}
async function refreshInterfaces(){
 const id=++netRequest,scope=scopeValue();
 if(!scope){$('netInfo').textContent='Укажи IPv4, чтобы определить LAN';return}
 $('netInfo').textContent='Определение интерфейсов…';
 try{
  const r=await fetch('/api/interfaces?scope='+encodeURIComponent(scope),{cache:'no-store'});const j=await r.json();
  if(id!==netRequest)return;
  $('netInfo').textContent=r.ok?'LAN: '+j.lan+' · WAN: '+j.wan+' (авто)':'Автоопределение не удалось. При необходимости укажи интерфейсы вручную.';
 }catch(e){if(id===netRequest)$('netInfo').textContent='Не удалось определить интерфейсы.'}
}
function scopeChanged(){
 $('manualScope').hidden=$('scope').value!=='manual';
 $('manualIP').required=$('scope').value==='manual';
 refreshInterfaces()
}
$('scope').addEventListener('change',scopeChanged);
$('manualIP').addEventListener('change',refreshInterfaces);
$('refreshDevices').addEventListener('click',refreshDevices);
renderAccess();status();connections();refreshDevices();setInterval(()=>{if(!busy){status();connections()}},5000);
