'use strict';
const $=id=>document.getElementById(id);
let busy=false, latest=null;
const buttons=['startButton','mark','restart','recovered','stop'];
function renderAccess(){
 const active=latest?.active===true, marked=latest?.output?.includes('Incident marked')===true;
 $('startButton').disabled=busy||!latest||active||latest.raw||latest.archive;
 $('mark').disabled=busy||!active||marked;
 $('restart').disabled=busy||!active||!marked;
 $('recovered').disabled=busy||!active||!marked;
 $('stop').disabled=busy||!(active||latest?.raw);
 const downloadable=latest?.archive===true&&!busy;
 $('deleteArchive').disabled=!downloadable;
 $('download').classList.toggle('disabled',!downloadable);$('download').setAttribute('aria-disabled',String(!downloadable));
}
async function status(){
 try{const r=await fetch('/api/status',{cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);latest=await r.json();const s=latest.output||'';$('log').textContent=s;
 $('state').textContent=s.includes('Finalizing:')?'Упаковка':s.includes('Recording:')?'Запись активна':latest.archive?'Архив готов':latest.active?'Состояние требует проверки':'Остановлено';
 const raw=s.match(/Raw KiB: (\d+)/),ram=s.match(/Available RAM KiB: (\d+)/),old=s.match(/Oldest retained: (\S+)/);
 $('raw').textContent=raw?(Number(raw[1])/1024).toFixed(1)+' МиБ':'—';
 $('ram').textContent=ram?Math.round(Number(ram[1])/1024)+' МиБ':'—';
 $('oldest').textContent=old?old[1].slice(11,19):'—';
 }catch(e){latest=null;$('state').textContent='Нет связи';$('log').textContent=String(e)}finally{renderAccess()}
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
$('start').addEventListener('submit',e=>{e.preventDefault();act('start',{scope:$('scope').value.trim(),depth:Number($('depth').value),lan:$('lan').value.trim(),wan:$('wan').value.trim(),pcap:$('pcap').checked})});
for(const k of ['mark','restart','recovered','stop'])$(k).addEventListener('click',()=>act(k));
$('download').addEventListener('click',e=>{if($('download').getAttribute('aria-disabled')==='true')e.preventDefault()});
$('deleteArchive').addEventListener('click',()=>{if(confirm('Архив уже скачан? Удалить его с маршрутизатора без возможности восстановления?'))act('delete-archive')});
renderAccess();status();connections();setInterval(()=>{if(!busy){status();connections()}},5000);
