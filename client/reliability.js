// muse-bridge v1 reliability: message ids, ACK, retry with backoff, dedup.
const crypto=require('crypto'),fs=require('fs'),path=require('path');
const {writeTmpExclusiveDurable}=require('./atomic');
// Dedup window: most recent `max` ids (FIFO), optionally persisted to
// `file` (JSON [[id,seenAtMs],...], mode 0600, atomic rename) so a
// restarted listener still suppresses replays; entries older than
// maxAgeMs (default 7 days, matching the inner-binding window) are
// pruned on load/check. A corrupt file is ignored (start empty)
// rather than blocking delivery, but load/save failures are logged
// with file context (never ids): silent persistence failure would
// mean replay suppression quietly stops surviving restarts. Both
// paths are high-frequency (every check), so the same error logs
// once until it changes or a success resets it. Reload-before-check
// merges ids a concurrent listener recorded.
// Same-error throttling equivalent to outbox.makeSameErrorLogger;
// kept local because outbox.js requires this module (circular).
function makeSameErrorLogger(prefix,log){
  let last=null;
  const report=(e)=>{const msg=require('./err-label').brokerErrLabel(e);
    if(msg===last)return false;last=msg;log(prefix+msg);return true;};
  report.reset=()=>{last=null;};
  return report;
}
const MAX_DEDUP_ID_LEN=512;
const MAX_DEDUP_FILE_BYTES=16*1024*1024;
const errCode=e=>{try{return e&&e.code;}catch{return undefined;}}; // G34
const opt=(o,n)=>{try{return o[n];}catch{return undefined;}}; // G35
const dflt=(v,d)=>v===undefined?d:v;
const validDedupId=id=>typeof id==='string'&&id.length>0&&id.length<=MAX_DEDUP_ID_LEN;
// G51 pid:token lock helpers, same shape/semantics as queue.js.
const pidAlive=pid=>{if(!Number.isSafeInteger(pid)||pid<=0)return false;
  try{process.kill(pid,0);return true;}
  catch(e){return errCode(e)==='EPERM';}};
const lockPid=content=>{const m=/^(\d+)(?::[0-9a-f]+)?$/i.exec(
  typeof content==='string'?content.trim():'');
  return m?Number(m[1]):null;};
const readLock=lock=>fs.statSync(lock).size>1024
  ?'\0oversize-lock':fs.readFileSync(lock,'utf8');
// Delivery metadata whitelist for dedup entries: bounded,
// control-char-free strings; inboxName is a basename only (never a
// path). Anything else is dropped, never stored or echoed.
const cleanMetaStr=(v,max)=>typeof v==='string'&&v&&v.length<=max&&
  !/[\u0000-\u001f\u007f]/.test(v)?v:undefined;
function cleanDedupMeta(meta){
  const out={};
  if(!meta||typeof meta!=='object'||Array.isArray(meta))return out;
  const from=cleanMetaStr(opt(meta,'from'),128);
  const kind=cleanMetaStr(opt(meta,'kind'),32);
  const inboxName=cleanMetaStr(opt(meta,'inboxName'),256);
  if(from)out.from=from;
  if(kind)out.kind=kind;
  if(inboxName&&!inboxName.includes('/')&&!inboxName.includes('\\'))
    out.inboxName=inboxName;
  return out;
}
class Dedup{
  // S6: default capacity must cover the 7-day inner mts window at
  // real group traffic (1000 FIFO evicted within days, measured
  // full on a live seat); 50000 ids ~2.8MB file, under the 16MB
  // load cap. Age pruning (7d) retires first; count is backstop.
  constructor(max=50000,opts={}){
    // Direct-construction guards (批G4): a negative max made
    // _prune loop forever on an empty Map (size > max never
    // false), NaN/Infinity meant unbounded growth. Illegal max
    // falls back to the 1000 default, huge finite is clamped.
    // opts non-object, non-function now/log, non-string file and
    // non-finite maxAgeMs likewise fall back; maxAgeMs <= 0
    // keeps its meaning (age pruning disabled).
    if(!opts||typeof opts!=='object'||Array.isArray(opts))opts={}; // G24: array opts = non-object
    this.max=Number.isInteger(max)&&max>0?Math.min(max,100000):50000;
    const rawFile=opt(opts,'file');
    this.file=typeof rawFile==='string'&&rawFile?rawFile:null;
    const rawAge=opt(opts,'maxAgeMs');
    this.maxAgeMs=rawAge===undefined?7*24*60*60*1000
      :Number.isFinite(rawAge)?rawAge:7*24*60*60*1000;
    const rawNow=opt(opts,'now');
    const nowFn=typeof rawNow==='function'?rawNow:null;
    // G24: now/log throwing must not penetrate the delivery path
    // (check is hot-path; a logging/clock fault must not suppress
    // or block delivery). now throw/non-finite -> Date.now,
    // log throw -> swallowed.
    this.now=()=>{try{const t=nowFn?nowFn():Date.now();
      return Number.isFinite(t)?t:Date.now();}catch{return Date.now();}};
    const optLog=opt(opts,'log');
    const rawLog=typeof optLog==='function'?optLog:console.error;
    const log=(...a)=>{try{rawLog(...a);}catch{/* swallow */}};
    this._loadErrorLog=makeSameErrorLogger(
      '警告：Dedup 状态文件读取/解析失败，重启后重放抑制可能失效 ('+
      this.file+')：',log);
    this._saveErrorLog=makeSameErrorLogger(
      '警告：Dedup 状态落盘失败，重启后重放抑制可能失效 ('+
      this.file+')：',log);
    this._chmodErrorLog=makeSameErrorLogger(
      '警告：Dedup 状态文件 chmod 0600 失败 ('+this.file+')：',log);
    // Throttle by error code, but log the actual tmp path: the tmp
    // name is random per save, so keying on the message would never
    // throttle, and logging only this.file leaves the tmp unfindable.
    this._log=log;this._unlinkWarnedCode=null;
    // G47 cross-process check lock bounds (fall back, never throw).
    const rawLockTimeout=opt(opts,'lockTimeoutMs');
    this.lockTimeoutMs=Number.isFinite(rawLockTimeout)&&rawLockTimeout>=0
      ?Math.min(rawLockTimeout,10000):2000;
    const rawLockStale=opt(opts,'lockStaleMs');
    this.lockStaleMs=Number.isFinite(rawLockStale)&&rawLockStale>0
      ?Math.min(rawLockStale,300000):10000;
    this._lockWarnLog=makeSameErrorLogger(
      '警告：Dedup 跨进程锁超时，本次只记内存不落盘 ('+this.file+')：',log);
    this.seen=new Map();this._load();
  }
  _prune(){
    if(this.maxAgeMs>0){const cut=this.now()-this.maxAgeMs;
      for(const [id,e] of this.seen) if(e.ts<cut) this.seen.delete(id);}
    while(this.seen.size>this.max&&this.seen.size>0)
      this.seen.delete(this.seen.keys().next().value);
  }
  _load(){
    if(!this.file)return;
    try{
      // S6: has() runs per inbound message; skip the full read+parse
      // when the file identity (ino/mtime/size) is unchanged.
      const st=fs.statSync(this.file);
      const sig=st.ino+':'+st.mtimeMs+':'+st.size;
      if(sig===this._loadSig){this._prune();return;}
      this._loadSig=sig;
      // G24: cap whole-file read; oversized state is ignored+logged,
      // never blocks delivery. Future timestamps clamp to now so
      // age pruning can still retire them.
      if(st.size>MAX_DEDUP_FILE_BYTES)
        throw new Error('dedup file too large');
      const rows=JSON.parse(fs.readFileSync(this.file,'utf8'));
      if(!Array.isArray(rows)) throw new Error('dedup file is not a JSON array');
      const now=this.now();
      for(const r of rows)
        if(Array.isArray(r)&&validDedupId(r[0])&&Number.isFinite(r[1]))
          if(!this.seen.has(r[0]))
            this.seen.set(r[0],{ts:Math.min(r[1],now),
              ...cleanDedupMeta(r[2])});
      this._loadErrorLog.reset();
    }catch(e){
      // Missing file is the normal first-run state; anything else
      // (corrupt JSON, wrong shape, unreadable) must be visible.
      if(errCode(e)==='ENOENT') this._loadErrorLog.reset();
      else this._loadErrorLog(new Error(require('./err-label').brokerErrLabel(e)));
      /* keep in-memory state, do not block; code/name only, JSON
         parse errors can echo file fragments (ids) */
    }
    this._prune();
  }
  _save(){
    if(!this.file)return;
    let tmp=null;
    try{
      fs.mkdirSync(path.dirname(this.file),{recursive:true,mode:0o700});
      // Rows stay [id,ts] for meta-less entries (old readers keep
      // working); metadata rides as a third element [id,ts,meta].
      tmp=writeTmpExclusiveDurable(this.file,JSON.stringify(
        [...this.seen].map(([id,e])=>{
          const meta=cleanDedupMeta(e);
          return Object.keys(meta).length?[id,e.ts,meta]:[id,e.ts];})),0o600);
      // chmod before rename: a pre-planted wide tmp/symlink target must
      // not land wide. Failure logs with context, never throws and
      // never carries ids; delivery must not block on dedup hygiene.
      try{fs.chmodSync(tmp,0o600);this._chmodErrorLog.reset();}
      catch(e){this._chmodErrorLog(e);}
      fs.renameSync(tmp,this.file);
      this._saveErrorLog.reset();
    }catch(e){
      if(tmp){try{fs.unlinkSync(tmp);this._unlinkWarnedCode=null;}
        // Label doubles as the warn-once dedup key: codeless errors
        // collapse to 'unknown' and warn once, by design.
        catch(err){const code=require('./err-label').brokerErrLabel(err);
          if(err&&errCode(err)!=='ENOENT'&&code!==this._unlinkWarnedCode){
            this._unlinkWarnedCode=code;
            this._log('警告：Dedup tmp 文件 unlink 失败 ('+tmp+')：'+code);}}}
      this._saveErrorLog(e);/* best-effort; delivery must not block */}
  }
  // G47: check-and-record is atomic across processes: load, test,
  // record and save all run inside a lockfile, so two listeners
  // cannot both judge the same id new. G51: lock form pid:token,
  // same shape as queue.js -- a stale-looking lock whose pid is
  // still alive is never stolen, and release only unlinks a lock
  // still holding our pid:token (a replaced lock is never
  // deleted). Lock timeout or lock errors never block delivery:
  // record in memory only and warn fixed wording. has() stays
  // read-only and lock-free.
  _acquireLock(){
    const lock=this.file+'.lock';
    const token=process.pid+':'+crypto.randomBytes(12).toString('hex');
    try{fs.mkdirSync(path.dirname(this.file),{recursive:true,mode:0o700});}
    catch(e){return null;}
    const deadline=Date.now()+this.lockTimeoutMs;
    for(;;){
      try{
        const fd=fs.openSync(lock,'wx',0o600);
        try{fs.writeSync(fd,token);}
        catch(e){try{fs.closeSync(fd);}catch{}
          try{fs.unlinkSync(lock);}catch{} return null;}
        try{fs.closeSync(fd);}catch{}
        return {lock,token};
      }catch(e){
        if(errCode(e)!=='EEXIST')return null;
        let content,mtimeMs;
        try{content=readLock(lock);
          mtimeMs=fs.statSync(lock).mtimeMs;}
        catch(e2){if(errCode(e2)==='ENOENT')continue;return null;}
        const stale=Date.now()-mtimeMs>this.lockStaleMs&&
          !pidAlive(lockPid(content));
        if(stale){
          // Reclaim only the exact lock judged stale.
          let again;
          try{again=readLock(lock);}
          catch(e2){if(errCode(e2)==='ENOENT')continue;return null;}
          if(again!==content)continue;
          try{fs.unlinkSync(lock);continue;}catch{/* wait below */}
        }
        if(Date.now()>=deadline)return null;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,5);
      }
    }
  }
  _releaseLock(held){
    if(!held)return;
    try{
      if(readLock(held.lock)===held.token)
        fs.unlinkSync(held.lock);
    }catch(e){/* already gone or replaced: never force */}
  }
  // G24: illegal id (non-string/empty/>512) is never recorded;
  // has=false, check=true (deliver, do not suppress), never throw.
  has(id){ if(!validDedupId(id)) return false;
    this._load(); return this.seen.has(id); }
  // Ack-semantics batch: delivery metadata {id,from,kind,inboxName,
  // ts} for a recorded id, or null. Lets the duplicate path log
  // mid/from, re-ACK only kind=msg, and warn when the recorded
  // inbox file is gone -- instead of silently re-ACKing any dup.
  meta(id){ if(!validDedupId(id)) return null;
    this._load(); const e=this.seen.get(id); if(!e) return null;
    return {id,from:e.from||null,kind:e.kind||null,
      inboxName:e.inboxName||null,ts:e.ts}; }
  check(id,meta){ if(!validDedupId(id)) return true;
    const clean=cleanDedupMeta(meta);
    // First delivery record wins; a later check only fills fields
    // the first record lacked (legacy rows carry no metadata).
    const record=()=>{
      const prev=this.seen.get(id);
      if(prev){
        let filled=false;
        for(const k of ['from','kind','inboxName'])
          if(!prev[k]&&clean[k]){prev[k]=clean[k];filled=true;}
        return filled;
      }
      this.seen.set(id,{ts:this.now(),...clean});this._prune();
      return true;
    };
    if(!this.file){
      const isNew=!this.seen.has(id); record(); return isNew;
    }
    const held=this._acquireLock();
    if(!held){
      this._load();
      const isNew=!this.seen.has(id);
      if(record()&&!isNew){/* filled in memory only */}
      if(isNew)this._lockWarnLog(new Error('dedup lock timeout'));
      return isNew;
    }
    try{
      this._load();
      const isNew=!this.seen.has(id);
      if(record())this._save();
      this._lockWarnLog.reset();
      return isNew;
    }finally{this._releaseLock(held);} }
}
function ackFor(msg,self){
  // G24: align with readFor strictness; malformed msg/id/self
  // throws explicitly, never echoes the offending value.
  // G47: msg.id read exactly once via safe-read (throwing/flipping
  // getter = fixed TypeError), id bounded like dedup ids (<=512,
  // no control chars), self must be a valid member name.
  let isMsg=false;
  try{isMsg=!!msg&&typeof msg==='object'&&!Array.isArray(msg);}catch{}
  if(!isMsg)throw new TypeError('ack needs the original message id');
  let id;
  try{id=msg.id;}catch{throw new TypeError('ack message id unreadable');}
  if(typeof id!=='string'||!id||id.length>512||
     /[\u0000-\u001f\u007f]/.test(id))
    throw new TypeError('ack needs the original message id');
  try{require('./crypto').checkName(self);}
  catch{throw new TypeError('ack needs a self name');}
  return {from:self,type:'ack',ack_id:id,ts:new Date().toISOString()}}
const {readFor}=require('./read'); // §5.1 read receipt, next to ackFor
// publish(payloadObj) -> Promise; waitAck(id,timeoutMs) -> Promise<boolean>
// id: reuse a caller-supplied message id (offline-queue flush rounds
// keep the original id so peer dedup suppresses duplicate delivery);
// a fresh UUID is generated when omitted.
async function sendWithRetry(opts){
  // Direct-construction guards (批G6): retries=Infinity with a
  // never-acking peer retried forever, NaN/negative returned a
  // bogus attempts count. Illegal retries fall back to 3 (0 kept:
  // send once), huge finite is clamped; timeoutMs/backoffMs
  // likewise. Non-function publish/waitAck is a programming
  // error, not a transient failure: throw, do not retry-mask it.
  if(!opts||typeof opts!=='object'||Array.isArray(opts))
    throw new TypeError('sendWithRetry opts required');
  // G35: per-field safe read, throwing getter = not provided.
  let publish=opt(opts,'publish'),waitAck=opt(opts,'waitAck'),
    text=opt(opts,'text'),from=opt(opts,'from'),
    retries=dflt(opt(opts,'retries'),3),timeoutMs=dflt(opt(opts,'timeoutMs'),6000),
    id=opt(opts,'id'),backoffMs=dflt(opt(opts,'backoffMs'),500),
    expectFrom=opt(opts,'expectFrom'),kind=opt(opts,'kind'),room=opt(opts,'room'),
    ackInfoFor=opt(opts,'ackInfoFor');
  if(typeof publish!=='function'||typeof waitAck!=='function')
    throw new TypeError('publish/waitAck must be functions');
  // G24: caller id, when present, must be a non-empty string
  // (same id is reused across retries for peer dedup); text/from
  // must be strings, from a valid member name. Malformed throws
  // explicitly instead of publishing a corrupt envelope.
  if(id!==undefined&&(typeof id!=='string'||!id))
    throw new TypeError('sendWithRetry id must be a non-empty string');
  if(typeof text!=='string')
    throw new TypeError('sendWithRetry text must be a string');
  require('./crypto').checkName(from);
  retries=Number.isInteger(retries)&&retries>=0?Math.min(retries,10):3;
  timeoutMs=Number.isFinite(timeoutMs)&&timeoutMs>0
    ?Math.min(timeoutMs,60000):6000;
  backoffMs=Number.isFinite(backoffMs)&&backoffMs>=0?Math.min(backoffMs,60000):500; // G24 clamp
  id=id||crypto.randomUUID();
  for(let attempt=0;attempt<=retries;attempt++){
    try{ await publish({from,id,ts:new Date().toISOString(),text,attempt}); }
    catch(e){ /* transient publish failure: fall through to retry */
      if(attempt<retries){await new Promise(r=>setTimeout(r,Math.min(backoffMs*2**attempt,4000)));continue}
      return {id,attempts:attempt+1,acked:false};
    }
    // G24: waitAck reject/throw counts as not-acked and retries
    // with the same id, like a publish failure; exhausting
    // retries returns acked:false instead of throwing.
    // G47: deadline is enforced here, not trusted to waitAck: race
    // it against timeoutMs, clear the timer, absorb a late reject
    // (no unhandled rejection), and only ===true counts as acked
    // (a truthy string/object must not fake delivery).
    let acked=false,timer=null;
    try{
      // Ack binding: the tracker only resolves for an ACK from the
      // intended recipient (pairwise) / a group ACK for group items.
      const waitP=Promise.resolve().then(()=>
        waitAck(id,timeoutMs,room?{expectFrom,kind,room}:{expectFrom,kind}));
      waitP.catch(()=>{});
      acked=await Promise.race([waitP,
        new Promise(r=>{timer=setTimeout(()=>r(false),timeoutMs);})]);
    }catch{ acked=false; }
    finally{ if(timer)clearTimeout(timer); }
    if(acked===true){
      let ackedBy=null;
      if(typeof ackInfoFor==='function'){
        try{const info=ackInfoFor(id);
          if(info&&typeof info.from==='string'&&info.from)
            ackedBy=info.from;}catch{/* metadata only */}
      }
      return {id,attempts:attempt+1,acked:true,ackedBy};
    }
    if(attempt<retries) await new Promise(r=>setTimeout(r,Math.min(backoffMs*2**attempt,4000)));
  }
  return {id,attempts:retries+1,acked:false};
}
module.exports={Dedup,ackFor,readFor,sendWithRetry};
