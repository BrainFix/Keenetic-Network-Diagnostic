// Exercise the real dashboard code without a browser or router.
const vm=require('node:vm'), fs=require('node:fs'), assert=require('node:assert/strict');
const elements=new Map();
const get=id=>{if(!elements.has(id))elements.set(id,{value:'all',textContent:'',disabled:false,addEventListener(){},classList:{toggle(){}},setAttribute(){}});return elements.get(id)};
const source=fs.readFileSync(require('node:path').join(__dirname,'../web/static/app.js'),'utf8');
const sandbox={document:{getElementById:get},fetch:async()=>({ok:true,json:async()=>sandbox.response}),setInterval(){},response:{}};
vm.createContext(sandbox);
// Avoid starting periodic refresh; test access state and render actual status responses.
vm.runInContext(source.slice(0,source.indexOf("renderAccess();status();connections();refreshDevices();")),sandbox);
(async()=>{
 for(const [output,active,archive,disabled,count,last] of [
  ['Recording: PID 1\nIncidents: 0',true,false,false,'0','—'],
  ['Recording: PID 1\nIncident marked; history frozen.\nIncidents: 3\nLast incident: 2027-01-01T23:10:36+0300',true,false,false,'3','23:10:36'],
  ['Stopping: PID 1\nIncidents: 3',true,false,true,'3','—'],
  ['Finalizing: PID 1\nIncidents: 3',true,false,true,'3','—'],
  ['Not recording\nIncidents: 3',false,true,true,'3','—'],
  ['Not recording',false,false,true,'0','—']
 ]){
  sandbox.response={output,active,archive,raw:active};
  await vm.runInContext('status()',sandbox);
  assert.equal(get('mark').disabled,disabled);
  assert.equal(get('incidentCount').textContent,count);
  assert.equal(get('lastIncident').textContent,last);
 }
 sandbox.response={output:'Recording: PID 1\nRaw KiB: 131072\nBudget KiB: 524288\nFree disk KiB: 2097152',active:true,raw:true};
 await vm.runInContext('status()',sandbox);
 assert.equal(get('storageProgress').value,25);
 assert.equal(get('storageNote').textContent,'25% · лимит 512 МиБ');
 assert.equal(get('diskFree').textContent,'Свободно на диске: 2.00 ГиБ');
 assert.equal(get('budget').disabled,true);
 sandbox.response={output:'Not recording\nRaw KiB: 530000\nBudget KiB: 524288\nLast stop reason: MARKED_STORAGE_LIMIT',active:false,archive:true};
 await vm.runInContext('status()',sandbox);
 assert.equal(get('storageProgress').value,100);
 assert.match(get('stopReason').textContent,/Достигнут лимит записи/);
 assert.equal(get('budget').disabled,false);
 console.log('PASS: repeated mark access, count, timestamp, stop/finalization/archive state');
})().catch(e=>{console.error(e);process.exitCode=1});
