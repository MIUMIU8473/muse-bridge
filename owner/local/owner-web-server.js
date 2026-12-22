'use strict';
const http = require('node:http');
const crypto = require('node:crypto');

const TOKEN_RE = /^[a-f0-9]{64}$/;
const REQ_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_BODY = 65536, MAX_MESSAGE = 16384, MAX_RECIPIENTS = 64;
const SAFE_FIELDS = ['seq','kind','observedAt','room','from','mid','ts','body','ackFor','category','eventType','detail','epoch','recipients','requestId','state'];
const safeName = x => typeof x === 'string' && x.length > 0 && x.length <= 128 &&
  !/[\x00-\x1f\x7f]/.test(x);
function safeMember(member) {
  const id = typeof member === 'string' ? member : member?.id;
  if (!safeName(id)) return null;
  const result={id};
  // Only an explicitly marked, adapter-verified presence record may add status.
  if(member && typeof member==='object' && member.presenceVerified===true){
    if(['offline','transport-only','ready','working','blocked'].includes(member.presence))result.presence=member.presence;
    if(typeof member.suspect==='boolean')result.suspect=member.suspect;
    if(typeof member.degraded==='boolean')result.degraded=member.degraded;
    if(typeof member.lastSeen==='string' && member.lastSeen.length<=40 && Number.isFinite(Date.parse(member.lastSeen)))result.lastSeen=member.lastSeen;
  }
  return result;
}
function eventView(row) {
  if (!row || typeof row !== 'object') throw new Error('invalid event');
  const out = {};
  for (const field of SAFE_FIELDS) {
    if (field === 'body' && !['msg','outbound'].includes(row.kind)) continue;
    if (field === 'body' && row.kind === 'outbound' && row.state !== 'intent') continue;
    if (Object.hasOwn(row, field)) out[field] = row[field];
  }
  return out;
}
function outboundStatus(value) {
  if (!value) return null;
  if (Array.isArray(value)) {
    if (!value.length) return null;
    return {intent:value.find(v => v.state === 'intent'),latest:value[value.length-1]};
  }
  if (value.intent && value.latest) return value;
  return {intent:value.state === 'intent' ? value : null,latest:value};
}
function validToken(provided, actual) {
  return typeof provided === 'string' && TOKEN_RE.test(provided) &&
    crypto.timingSafeEqual(Buffer.from(provided),Buffer.from(actual));
}
function baseHeaders(res) {
  res.setHeader('Cache-Control','no-store');
  res.setHeader('Pragma','no-cache');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('Cross-Origin-Resource-Policy','same-origin');
  res.setHeader('Cross-Origin-Opener-Policy','same-origin');
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'");
}
function writeJson(res,status,obj) {
  if (res.destroyed || res.writableEnded) return;
  res.writeHead(status, {'Content-Type':'application/json; charset=utf-8'});
  res.end(JSON.stringify(obj));
}
function parseBound(url, name) {
  const values = url.searchParams.getAll(name);
  if (values.length === 0) return undefined;
  if (values.length !== 1 || !/^\d+$/.test(values[0])) throw new Error('bad paging');
  const n=Number(values[0]);
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('bad paging');
  return n;
}
function readJson(req) {
  return new Promise((resolve,reject) => {
    let size=0; const bufs=[];
    req.on('data',chunk=>{
      size+=chunk.length;
      if(size>MAX_BODY){reject(new Error('too large')); req.destroy();return;}
      bufs.push(chunk);
    });
    req.on('end',()=>{try{resolve(JSON.parse(Buffer.concat(bufs).toString('utf8')));}catch(e){reject(e);}});
    req.on('error',reject);req.on('aborted',()=>reject(new Error('aborted')));
  });
}
function createOwnerWebServer({history, adapter, uiHtml, ownerName, room='pairwise', connection=()=>({state:'unknown'}), port=0, enableSend=false, canSend=()=>true, onArchiveFault=()=>{}}={}) {
  if (!history || !adapter || typeof uiHtml !== 'string' || !safeName(ownerName) || !safeName(room) ||
      !Number.isInteger(port)||port<0||port>65535||typeof canSend!=='function'||typeof onArchiveFault!=='function') throw new TypeError('invalid owner server options');
  const token=crypto.randomBytes(32).toString('hex');
  let listenPort=port, inFlight=false, nextSendAt=0, active=0, archiveFault=false;
  const sendingAllowed=()=>{
    if(enableSend!==true||archiveFault)return false;
    try{return canSend()===true;}catch(e){return false;}
  };
  const callHistory=(method,...args)=>{
    try{return history[method](...args);}catch(e){
      if(!archiveFault){
        archiveFault=true;
        // Callback gets no raw history error or secret. Mark the service
        // failed and stop observing even when MQTT is quiet.
        try{const result=onArchiveFault();if(result&&typeof result.catch==='function')result.catch(()=>{});}catch(ignore){}
      }
      throw e;
    }
  };
  const knownMembers = () => (adapter.members() || []).map(safeMember).filter(Boolean).filter(m=>m.id!==ownerName);
  const getConnection = () => {
    const c=connection()||{};
    // Never return broker address, topic, secret, raw error, or key material.
    if(archiveFault)return {state:'recording-failed'};
    return {state:typeof c.state==='string' && ['unknown','connecting','connected','disconnected','subscribed','error','ready','offline','recording-failed'].includes(c.state) ? c.state : 'unknown'};
  };
  const fail=(res,status,code)=>writeJson(res,status,{error:code});
  async function handler(req,res) {
    baseHeaders(res);
    const host='127.0.0.1:'+listenPort, origin='http://'+host;
    if (req.socket.remoteAddress !== '127.0.0.1' || req.headers.host!==host ||
      (req.headers.origin && req.headers.origin!==origin) ||
      req.headers['sec-fetch-site']==='cross-site') return fail(res,403,'local_origin_required');
    if (active>=16) return fail(res,429,'busy');
    active++;
    try {
      if (typeof req.url !== 'string' || req.url.length>4096 || !req.url.startsWith('/') || req.url.startsWith('//'))
        return fail(res,400,'invalid_path');
      const url=new URL(req.url,origin);
      if (url.pathname==='/' && req.method==='GET' && !url.search) {
        res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});res.end(uiHtml);return;
      }
      if (!validToken(req.headers['x-muse-session'],token)) return fail(res,403,'session_required');
      if(url.pathname==='/api/state' && req.method==='GET'){
        let after,before,limit;
        try{
          after=parseBound(url,'after'); before=parseBound(url,'before'); limit=parseBound(url,'limit')??200;
          if((after!==undefined && before!==undefined) || before===0 || limit<1 || limit>200 ||
             [...url.searchParams.keys()].some(k=>!['after','before','limit'].includes(k))) throw new Error('bad paging');
        }catch(e){return fail(res,400,'invalid_paging');}
        const p=callHistory('page',{after,before,limit});
        const events=p.events.map(eventView);
        return writeJson(res,200,{events,next:events.length?events[events.length-1].seq:(after??0),
          more:!!(p.more??p.hasMore),hasOlder:!!p.hasOlder,members:knownMembers(),
          connection:getConnection(),ownerName,sendEnabled:sendingAllowed()});
      }
      if(url.pathname==='/api/send'){
        if(req.method!=='POST')return fail(res,405,'post_required');
        if(req.headers.origin!==origin) return fail(res,403,'local_origin_required');
        if(url.search) return fail(res,400,'invalid_path');
        if(enableSend!==true) return fail(res,403,'send_disabled');
        if(!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers['content-type']||''))
          return fail(res,415,'json_required');
        if (req.headers['content-length'] && (!/^\d+$/.test(req.headers['content-length']) ||
          Number(req.headers['content-length'])>MAX_BODY)) return fail(res,413,'body_too_large');
        let data;
        try{data=await readJson(req);}catch(e){return fail(res,400,'invalid_json');}
        if(!data || typeof data!=='object' || Array.isArray(data) ||
          Object.keys(data).sort().join(',')!=='body,recipients,requestId' ||
          typeof data.requestId!=='string'||!REQ_RE.test(data.requestId) ||
          typeof data.body!=='string' || !data.body.trim() || Buffer.byteLength(data.body)>MAX_MESSAGE ||
          !Array.isArray(data.recipients)||!data.recipients.length||data.recipients.length>MAX_RECIPIENTS||
          !data.recipients.every(safeName) || new Set(data.recipients).size!==data.recipients.length)
            return fail(res,400,'invalid_send_request');
        const requestId=data.requestId.toLowerCase(), body=data.body, recipients=[...data.recipients].sort();
        let prior=outboundStatus(callHistory('getOutbound',requestId));
        if(prior){
          if(!prior.intent || prior.intent.body!==body ||
             JSON.stringify([...prior.intent.recipients].sort())!==JSON.stringify(recipients))
            return fail(res,409,'request_id_conflict');
          // A persisted intent without outcome is never re-sent.
          const state=prior.latest.state==='broker_accepted'?'broker_accepted':'uncertain';
          return writeJson(res,200,{requestId,mid:prior.intent.mid,state});
        }
        if(!sendingAllowed()) return fail(res,503,'send_unavailable');
        if(inFlight||Date.now()<nextSendAt)return fail(res,429,'send_busy');
        if(!recipients.every(n=>knownMembers().some(m=>m.id===n)))
          return fail(res,400,'unknown_recipient');
        inFlight=true; nextSendAt=Date.now()+500;
        try{
          let prepared;
          try{prepared=await adapter.prepareSend({body,recipients});}catch(e){return fail(res,400,'prepare_failed');}
          const mid=prepared.id??prepared.mid, ts=prepared.ts;
          if(typeof mid!=='string'||!REQ_RE.test(mid)||typeof ts!=='string')return fail(res,500,'prepare_failed');
          const event={kind:'outbound',observedAt:new Date().toISOString(),room,from:ownerName,
            mid,ts,requestId,body,recipients,state:'intent'};
          // Connection/recording may have changed while preparing the envelope.
          if(!sendingAllowed())return fail(res,503,'send_unavailable');
          const saved=callHistory('append',event);
          // Unexpected concurrently persisted intent: don't publish a second packet.
          if(saved?.duplicate) return fail(res,409,'request_id_conflict');
          let state='uncertain';
          if(sendingAllowed()){
            try{const result=await adapter.publishPrepared(prepared);if(result?.state==='broker_accepted')state='broker_accepted';}catch(e){}
          }
          try{callHistory('append',{kind:'outbound',observedAt:new Date().toISOString(),room,from:ownerName,
            mid,ts,requestId,state});}
          catch(e){state='uncertain';}
          return writeJson(res,200,{requestId,mid,state});
        }finally{inFlight=false;}
      }
      return fail(res,404,'not_found');
    }catch(e){return fail(res,500,'operation_failed');}
    finally{active--;}
  }
  const server=http.createServer({maxHeaderSize:8192,requestTimeout:10000,headersTimeout:5000},handler);
  server.maxRequestsPerSocket=50;server.keepAliveTimeout=2000;
  return {server,sessionToken:token,async start(){
      await new Promise((resolve,reject)=>{server.once('error',reject); server.listen(port,'127.0.0.1',()=>{server.off('error',reject);resolve();});});
      listenPort=server.address().port;return 'http://127.0.0.1:'+listenPort+'/#'+token;
    },async close(){if(server.listening) await new Promise((resolve,reject)=>server.close(e=>e?reject(e):resolve()));}};
}
module.exports={createOwnerWebServer};
