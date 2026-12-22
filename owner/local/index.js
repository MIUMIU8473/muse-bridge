'use strict';
// Local Owner service. Installation is explicit; no process or config is modified by importing.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const os = require('node:os');
const {openHistory} = require('./history');
const {createOwnerProtocolAdapter} = require('./protocol-adapter');
const {createOwnerWebServer} = require('./owner-web-server');

function privateDirectory(dir) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir,{mode:0o700});
  const st=fs.lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink() ||
      (process.platform!=='win32' && (st.mode&0o077)))
    throw Error('Owner local history directory is not private; check permissions.');
}
function contextID(cfg) {
  // Stable per configured channel; use opaque digest only for local directory separation.
  return crypto.createHash('sha256').update(JSON.stringify(
    [cfg.ownerName,cfg.broker,cfg.topic,cfg.room||null])).digest('hex');
}
async function startOwnerLocal({cfg,dir,port=0,enableSend=false,uiHtml,historyLimits={},
  adapterFactory=createOwnerProtocolAdapter,historyFactory=openHistory,
  serverFactory=createOwnerWebServer,audit}={}) {
  // Dependencies injectable for offline verification; production caller validates cfg.
  const config={...cfg,logicalRoom:'channel-'+contextID(cfg).slice(0,24)};
  const history=historyFactory({dir,...historyLimits});
  let transport,web,ended=false,closing=false,failed=false,connection={state:'connecting'};
  const archiveFault=()=>{
    failed=true;connection={state:'recording-failed'};
    try {transport?.close();} catch {}
  };
  const eventHandler=(event)=>{
    if(ended||failed) return;
    if(event.kind==='gap') {
      const states={connecting:'connecting',connected:'connected',
        disconnected:'disconnected','transport-error':'error',
        'subscribe-failed':'error','inbound-overflow':'error'};
      connection={state:states[event.category]||'unknown'};
    }
    try {
      if(event.kind==='msg'&&audit) audit.record({type:'owner-view',
        actor:config.ownerName,room:config.room,from:event.from,mid:event.mid||null});
      history.append(event);
    } catch(e) {
      // Do not keep receiving and silently dropping records on storage failure.
      archiveFault();
      throw Error('Owner history recording stopped; inspect local store before continuing.');
    }
  };
  try {
    const adapter=adapterFactory({config});
    web=serverFactory({history,adapter,uiHtml,ownerName:adapter.ownerName,
      room:adapter.room,port,enableSend,connection:()=>connection,
      canSend:()=>!ended&&!closing&&!failed&&connection.state==='connected',onArchiveFault:archiveFault});
    const url=await web.start();
    transport=adapter.startWatch(eventHandler);
    return {url, async close(){
      if(ended||closing)return;closing=true;
      try { if(transport) { transport.close(); if(transport.idle)await transport.idle(); } }
      finally { ended=true;try {await web.close();} finally {history.close();} }
    }};
  } catch(e) {
    ended=true;
    try {transport?.close();} catch{}
    try {if(web)await web.close();} finally {history.close();}
    throw e;
  }
}
async function main(argv) {
  if(argv.some(x=>x!=='--allow-send')||argv.filter(x=>x==='--allow-send').length>1)
    throw Error('Usage: node owner/local/index.js [--allow-send]');
  const owner=require('../owner');
  const cfg=owner.loadConfig();
  owner.requireBrokerAndTopic(cfg);
  // Only the new history subdirectory is created; no owner key directory is edited.
  const base=path.resolve(os.homedir(),'.muse-bridge');
  if(!fs.existsSync(base))fs.mkdirSync(base,{mode:0o700});
  const baseStat=fs.lstatSync(base);
  if(!baseStat.isDirectory()||baseStat.isSymbolicLink())throw Error('Invalid Owner state directory');
  const historyRoot=path.join(base,'owner-web-history');
  privateDirectory(historyRoot);
  const dir=path.join(historyRoot,contextID(cfg));
  const {createAuditLog}=require('../../client/audit');
  const audit=createAuditLog({retentionDays:cfg.auditRetentionDays,file:cfg.auditFile||undefined});
  const uiHtml=fs.readFileSync(path.join(__dirname,'owner-web-ui.html'),'utf8');
  const historyLimits={};
  for(const [field,env] of [['maxFileBytes','MB_OWNER_HISTORY_MAX_BYTES'],['maxRecords','MB_OWNER_HISTORY_MAX_RECORDS']]) {
    if(process.env[env]!==undefined){
      if(!/^\d+$/.test(process.env[env])) throw Error('Invalid Owner history capacity configuration');
      historyLimits[field]=Number(process.env[env]);
    }
  }
  const service=await startOwnerLocal({cfg,dir,enableSend:argv.includes('--allow-send'),uiHtml,audit,historyLimits});
  // Session link stays in local terminal, not logs/audit or a remote service.
  console.log('Owner web: '+service.url);
  console.log('Keep this local process running to record while the browser is closed. Ctrl-C stops it.');
  let closing=false;
  const close=async()=>{if(closing)return;closing=true;try{await service.close();}catch{process.exitCode=1;}};
  process.once('SIGINT',close);process.once('SIGTERM',close);
}
if(require.main===module)main(process.argv.slice(2)).catch(()=>{
  console.error('Owner local service failed to start. Check configuration, private history permissions and dependencies; no automatic reset.');
  process.exitCode=1;
});
module.exports={startOwnerLocal,contextID};
