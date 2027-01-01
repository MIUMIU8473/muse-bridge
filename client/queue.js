// muse-bridge offline queue: persistent FIFO for messages that could
// not be sent yet (peer/broker unreachable). Payloads are opaque JSON
// values -- callers enqueue ciphertext, never plaintext or key material.
// Storage is a single JSON file, rewritten atomically (tmp + rename,
// mode 0600) on every mutation, so a process restart recovers the queue
// exactly as of the last completed operation.
//
// send.js (enqueue/flush) and listen.js (flush) normally share one
// queue file from different processes, so every operation reloads the
// file first and mutations run under a lockfile; without that, one
// process persisting its stale in-memory snapshot would silently
// overwrite the other's enqueue/ack. The lock is held only for the
// synchronous reload-mutate-persist step, never across network waits.
const fs=require('fs'),path=require('path'),crypto=require('crypto');
const {writeTmpExclusiveDurable,warnUnlink}=require('./atomic');
const clone=v=>JSON.parse(JSON.stringify(v));
const sleepSync=ms=>Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,ms);
// A lock that cannot be unlinked blocks every queue op; ENOENT means
// already gone, anything else warns path + error code, never payload.
// G34: err.code getter throwing reads as non-ENOENT; lock non-string
// fixed placeholder; log throwing swallowed (diagnostic only).
const errCode=e=>{try{return e&&e.code;}catch{return undefined;}};
const opt=(o,n)=>{try{return o[n];}catch{return undefined;}}; // G35
const dflt=(v,d)=>v===undefined?d:v;
const warnLockUnlink=(log,lock,err)=>{ if(err&&errCode(err)!=='ENOENT')
  try{log('警告：离线队列锁文件 unlink 失败 ('+
    (typeof lock==='string'&&lock?lock:'<lock>')+')：'+
    require('./err-label').brokerErrLabel(err));}catch{} };

const DEFAULT_MAX_BYTES=64*1024*1024;
const itemBytes=item=>Buffer.byteLength(JSON.stringify(item));
// G51: entry ids are UUIDs at every entry point (enqueue /
// enqueueMany / outbox enqueueMessage(s)), matching the wire
// envelope contract; production callers all pass randomUUID().
// Stored legacy non-UUID ids still load and drain (see _load):
// the contract gates entry, it does not quarantine old mail.
const UUID_RE=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// G51: legitimate backoff never exceeds 60s (recordFailure cap),
// so a nextRetryAt further out is poison/clock damage, not a
// schedule to honour (see _load clamp + outbox defer bound).
const MAX_NEXT_RETRY_MS=60000;
// Canonical JSON for payload identity: key order must not turn a
// same-payload re-enqueue into a false conflict.
const canon=v=>Array.isArray(v)?'['+v.map(canon).join(',')+']'
  :v&&typeof v==='object'
    ?'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}'
    :JSON.stringify(v);
const payloadEq=(a,b)=>{try{return canon(a)===canon(b);}catch{return false;}};
// G51: same id, different payload is a conflict, never a silent
// no-op that loses the new message. Fixed wording: neither the
// id nor either payload is echoed.
const conflictError=()=>{const e=new Error('offline queue id conflict');
  e.code='QUEUE_ID_CONFLICT';return e;};
// G51 lock form pid:token (queue + reliability Dedup, same shape):
// a stale-looking lock whose pid is still alive is never stolen
// (mtime alone cannot tell a slow holder from a dead one), and
// release unlinks only a lock still holding our own token, so a
// replaced lock is never deleted. pid reuse fails safe: the
// waiter times out instead of breaking mutual exclusion.
const pidAlive=pid=>{if(!Number.isSafeInteger(pid)||pid<=0)return false;
  try{process.kill(pid,0);return true;}
  catch(e){return errCode(e)==='EPERM';}};
const lockPid=content=>{const m=/^(\d+)(?::[0-9a-f]+)?$/i.exec(
  typeof content==='string'?content.trim():'');
  return m?Number(m[1]):null;};
// Bounded lock read: a poison oversize lock file is never slurped
// whole; it reads as a marker that matches no held token and
// carries no pid (stale-reclaimable, never released by us).
const readLock=lock=>fs.statSync(lock).size>1024
  ?'\0oversize-lock':fs.readFileSync(lock,'utf8');
class OfflineQueue{
  // file: path of the queue file. max: cap on queued items (and on
  // dead letters). maxRetries: failed attempts allowed before an item
  // is moved to the dead-letter list instead of being retried again.
  constructor(file,opts={}){
    // Direct-construction guards (批G5): lockTimeoutMs=NaN made
    // the deadline NaN so a contended lock waited forever;
    // lockStaleMs<=0 judged a live lock stale and stole it,
    // breaking mutual exclusion. Illegal lock fields fall back
    // to defaults (timeout 0 kept: try once, no wait), huge
    // finite values are clamped. max/maxBytes/maxRetries keep
    // their explicit TypeError contract and are deliberately
    // NOT clamped (batch G11): a huge value there is explicit
    // operator configuration, i.e. intent, not poison.
    // G45: array opts read as defaults (no smuggled fields); a
    // revoked proxy is a fixed TypeError, never a bare throw.
    try{ if(!opts||typeof opts!=='object'||Array.isArray(opts))opts={}; }
    catch(e){ throw new TypeError('queue options must be an object'); }
    // G35: per-field safe read; throwing getter = not provided
    // (default), readable malformed values keep TypeError contract.
    const max=dflt(opt(opts,'max'),1000),
      maxBytes=dflt(opt(opts,'maxBytes'),DEFAULT_MAX_BYTES),
      maxRetries=dflt(opt(opts,'maxRetries'),5),
      lockTimeoutMs=dflt(opt(opts,'lockTimeoutMs'),5000),
      lockStaleMs=dflt(opt(opts,'lockStaleMs'),10000),
      log=dflt(opt(opts,'log'),console.error);
    if(typeof file!=='string'||!file)
      throw new TypeError('queue file path required');
    if(!Number.isInteger(max)||max<1) throw new TypeError('max must be a positive integer');
    if(!Number.isInteger(maxBytes)||maxBytes<1) throw new TypeError('maxBytes must be a positive integer');
    if(!Number.isInteger(maxRetries)||maxRetries<1) throw new TypeError('maxRetries must be a positive integer');
    this.file=file; this.max=max; this.maxBytes=maxBytes; this.maxRetries=maxRetries;
    const rawLog=typeof log==='function'?log:console.error;
    this.log=(...a)=>{try{rawLog(...a);}catch{/* G34 swallow */}};
    this.lockTimeoutMs=Number.isFinite(lockTimeoutMs)&&lockTimeoutMs>=0
      ?Math.min(lockTimeoutMs,60000):5000;
    this.lockStaleMs=Number.isFinite(lockStaleMs)&&lockStaleMs>0
      ?Math.min(lockStaleMs,300000):10000;
    this.items=[]; this.dead=[]; this.corruptBackup=null;
    this._withLock(()=>this._load(true,true));
  }
  get size(){ this._load(); return this.items.length; }
  // Check both lists in one disk snapshot. A missing id by itself
  // says nothing about delivery: only the sender can prove an ACK.
  itemState(id){
    this._load();
    const stillQueued=this.items.some(i=>i.id===id);
    return {stillQueued,deadLetter:!stillQueued&&this.dead.some(i=>i.id===id)};
  }
  // Per-recipient depth + oldest age for status observability:
  // total size alone cannot show whose lane is backing up when a
  // peer is offline. Recipient is payload.to (ciphertext envelope);
  // anything else groups under 'unknown'. Never throws on a stored
  // item shape that passed load validation.
  summary(now=Date.now()){
    this._load();
    const t=Number.isFinite(now)?now:Date.now();
    const by=new Map();
    for(const item of this.items){
      const to=item&&item.payload&&typeof item.payload.to==='string'
        &&item.payload.to?item.payload.to:'unknown';
      const enq=Date.parse(item&&item.enqueuedAt);
      const age=Number.isFinite(enq)?Math.max(0,t-enq):null;
      const cur=by.get(to)||{to,depth:0,oldestAgeMs:null};
      cur.depth+=1;
      if(age!==null&&(cur.oldestAgeMs===null||age>cur.oldestAgeMs))
        cur.oldestAgeMs=age;
      by.set(to,cur);
    }
    const byRecipient=[...by.values()].sort((a,b)=>a.to<b.to?-1:a.to>b.to?1:0);
    return {remaining:this.items.length,byRecipient};
  }
  summaryByRecipient(now){ return this.summary(now).byRecipient; }
  // Reload from disk so other processes' updates are visible. A missing
  // file only means "empty" at construction; afterwards it means the
  // file was quarantined/removed externally, and keeping the in-memory
  // copy (recreated on next persist) loses less than resetting.
  // G45: read APIs load read-only -- a corrupt file is quarantined
  // (renamed) only under the lock (construction/_mutate), so an
  // unlocked reader can never rename away a queue another process
  // just recovered; readers keep their in-memory copy until then.
  // G51: stat hard cap before any read: a poison/huge queue file
  // must not be slurped whole into memory. The cap leaves room
  // for a legitimate full queue (items + dead, each up to
  // maxBytes, plus JSON overhead) and for legacy files over a
  // since-lowered maxBytes, which load and drain (enqueue
  // QUEUE_FULL is the backstop) instead of being quarantined.
  _hardCapBytes(){
    return Math.max(128*1024*1024,this.maxBytes*2+1024*1024);
  }
  // Quarantine: rename aside, never delete -- the original bytes
  // stay recoverable at corruptBackup for manual audit/recovery.
  _quarantine(oversizeBytes){
    // Random suffix: two quarantines in one millisecond must
    // not overwrite the earlier preserved original.
    this.corruptBackup=this.file+'.corrupt.'+Date.now()+'.'+
      crypto.randomBytes(4).toString('hex');
    try{ fs.renameSync(this.file,this.corruptBackup); }
    catch(e2){ if(errCode(e2)!=='ENOENT') throw e2; this.corruptBackup=null; }
    if(this.corruptBackup)
      this.log(oversizeBytes
        ?'警告：离线队列文件超过硬顶（'+oversizeBytes+' 字节），已隔离到 '+
          this.corruptBackup+'（原文件 '+this.file+'），从空队列继续'
        :'警告：离线队列文件损坏，已隔离到 '+this.corruptBackup+
          '（原文件 '+this.file+'），从空队列继续');
    this.items=[]; this.dead=[];
  }
  _load(initial=false,quarantine=false){
    let st;
    try{ st=fs.statSync(this.file); }
    catch(e){ if(errCode(e)==='ENOENT'){ if(initial){this.items=[];this.dead=[];} return; } throw e; }
    // G51: over the hard cap the file is isolated unread (under
    // the lock only, like corrupt quarantine; readers keep their
    // in-memory copy). Within the cap, over max/maxBytes still
    // loads: draining old mail beats quarantining it.
    if(st.size>this._hardCapBytes()){
      if(quarantine) this._quarantine(st.size);
      return;
    }
    let raw;
    try{ raw=fs.readFileSync(this.file,'utf8'); }
    catch(e){ if(errCode(e)==='ENOENT'){ if(initial){this.items=[];this.dead=[];} return; } throw e; }
    // Grew past the cap between stat and read: same isolation.
    if(Buffer.byteLength(raw,'utf8')>this._hardCapBytes()){
      if(quarantine) this._quarantine(Buffer.byteLength(raw,'utf8'));
      return;
    }
    try{
      const data=JSON.parse(raw);
      if(data.version!==1||!Array.isArray(data.items)||!Array.isArray(data.dead))
        throw new Error('unrecognized queue file shape');
      // G45: _load enforces the same contract as enqueue -- id
      // non-empty string, ids unique across items+dead, payload
      // non-empty string or non-array object, attempts safe-int.
      // Any bad item quarantines the whole file (original kept as
      // corruptBackup for audit); over max/maxBytes does NOT
      // quarantine, an old queue drains and enqueue QUEUE_FULL
      // is the backstop. G51: stored ids are not re-gated on
      // UUID (entry contract only) so legacy mail still drains.
      const seen=new Set();
      for(const item of [...data.items,...data.dead]){
        if(!item||typeof item!=='object'||Array.isArray(item)||
           typeof item.id!=='string'||!item.id||seen.has(item.id)||
           !Number.isSafeInteger(item.attempts)||item.attempts<0||
           !((typeof item.payload==='string'&&item.payload)||
             (item.payload&&typeof item.payload==='object'&&
              !Array.isArray(item.payload))))
          throw new Error('unrecognized queue item shape');
        seen.add(item.id);
      }
      // G51: nextRetryAt validation/clamp, never quarantine (G11):
      // legitimate backoff caps at 60s from its anchor
      // (lastAttemptAt, else enqueuedAt), so a value beyond
      // now+60s cannot be a legitimate schedule -- it is poison/
      // clock damage and reads as due (null), matching outbox
      // flush/delay. Within now+60s, a value beyond anchor+60s
      // clamps to anchor+60s. Unparseable also reads as due. A
      // far-future value can therefore never defer the FIFO
      // without bound; sending early is safe (peer dedup).
      const nowMs=Date.now();
      for(const item of [...data.items,...data.dead]){
        if(item.nextRetryAt===undefined||item.nextRetryAt===null) continue;
        const due=typeof item.nextRetryAt==='string'
          ?Date.parse(item.nextRetryAt):NaN;
        if(!Number.isFinite(due)||due>nowMs+MAX_NEXT_RETRY_MS){
          item.nextRetryAt=null; continue;
        }
        const anchor=[item.lastAttemptAt,item.enqueuedAt]
          .map(v=>typeof v==='string'?Date.parse(v):NaN)
          .find(Number.isFinite);
        if(anchor!==undefined&&due>anchor+MAX_NEXT_RETRY_MS)
          item.nextRetryAt=new Date(anchor+MAX_NEXT_RETRY_MS).toISOString();
      }
      this.items=data.items; this.dead=data.dead;
    }catch(e){
      if(!quarantine) return; // G45 read-only: keep in-memory copy
      // Never silently discard a damaged queue: set it aside for manual
      // recovery and start empty so sending is not blocked forever.
      // Log here, once, at the quarantine site (original + quarantine
      // path, never payload): callers like daemon openQueue have no
      // corruptBackup check of their own, so relying on send/listen
      // to warn afterwards left the main path blind.
      this._quarantine();
    }
  }
  _persist(){
    fs.mkdirSync(path.dirname(this.file),{recursive:true,mode:0o700});
    const tmp=writeTmpExclusiveDurable(this.file,
      JSON.stringify({version:1,items:this.items,dead:this.dead}),0o600);
    // chmod before rename; failure logs with context, never throws
    // (queue payloads are ciphertext; blocking send is worse).
    try{ fs.chmodSync(tmp,0o600); }
    catch(e){ this.log('警告：离线队列文件 chmod 0600 失败 ('+this.file+
      ')：'+require('./err-label').brokerErrLabel(e)); }
    try{ fs.renameSync(tmp,this.file); }
    catch(e){ try{fs.unlinkSync(tmp);}
      catch(e2){warnUnlink(tmp,e2,'离线队列 tmp 文件',this.log);} throw e; }
  }
  _withLock(fn){
    fs.mkdirSync(path.dirname(this.file),{recursive:true,mode:0o700});
    const lock=this.file+'.lock', deadline=Date.now()+this.lockTimeoutMs;
    // G51: pid:token, same shape as reliability Dedup.
    const held=process.pid+':'+crypto.randomBytes(12).toString('hex');
    let fd=null;
    while(fd===null){
      try{ fd=fs.openSync(lock,'wx',0o600);
        try{ fs.writeSync(fd,held); }
        catch(e){ // no pid-less lock left to wait out the stale window
          try{fs.closeSync(fd);}catch(e2){}
          try{fs.unlinkSync(lock);}catch(e2){warnLockUnlink(this.log,lock,e2);}
          throw e;
        } }
      catch(e){
        if(errCode(e)!=='EEXIST') throw e;
        // A lock left by a killed process must not block forever,
        // but a stale-looking lock with a live pid is never stolen.
        let content,mtimeMs;
        try{ content=readLock(lock);
          mtimeMs=fs.statSync(lock).mtimeMs; }
        catch(e2){ if(errCode(e2)==='ENOENT') continue; throw e2; }
        const stale=Date.now()-mtimeMs>this.lockStaleMs&&
          !pidAlive(lockPid(content));
        if(stale){
          // Reclaim only the exact lock judged stale: if the
          // content changed, a new holder owns it now.
          let again;
          try{ again=readLock(lock); }
          catch(e2){ if(errCode(e2)==='ENOENT') continue; throw e2; }
          if(again!==content) continue;
          try{ fs.unlinkSync(lock); }
          catch(e2){ if(errCode(e2)==='ENOENT') continue;
            // Stale reclaim failed: warn, then keep throwing (retrying
            // here would spin until the lock timeout, spamming warns).
            warnLockUnlink(this.log,lock,e2); throw e2; }
          continue;
        }
        if(Date.now()>=deadline){
          const err=new Error('offline queue lock timeout: '+lock);
          err.code='QUEUE_LOCK_TIMEOUT'; throw err;
        }
        sleepSync(10);
      }
    }
    try{ return fn(); }
    finally{ try{fs.closeSync(fd);}catch(e){}
      // G51 token-verified release: unlink only our own lock; a
      // lock replaced meanwhile belongs to its new holder.
      try{ if(readLock(lock)===held) fs.unlinkSync(lock); }
      catch(e){ warnLockUnlink(this.log,lock,e); } }
  }
  // Reload + mutate + persist atomically w.r.t. other queue processes.
  _mutate(fn){ return this._withLock(()=>{ this._load(false,true); return fn(); }); }
  // Serialize outbound ring saves/recovery with other processes using
  // this queue. Callback is synchronous and must not mutate the queue.
  withGroupLock(fn){ return this._withLock(fn); }
  // Enqueue a payload; returns the stored item {id,payload,attempts,
  // enqueuedAt,lastAttemptAt,nextRetryAt}. Re-enqueueing an id that is
  // already queued with the same payload is a no-op returning the
  // existing item (idempotent, matching reliability.js dedup); the
  // same id with a different payload throws QUEUE_ID_CONFLICT (G51,
  // dead letters included); a same-payload dead id is revived.
  // Throws an error with code QUEUE_FULL when the cap is reached.
  enqueue(payload,opts={}){
    // Direct-call guards (batch G31): payload must be a non-empty
    // string or a non-array object (production enqueues objects,
    // tests strings); null/number/boolean/array/empty-string used
    // to silently land on disk. opts non-object bare-threw on
    // destructuring (null) or silently passed (42). Both guards run
    // before _mutate: zero mutation, zero disk write on rejection.
    let payloadOk=false;
    try{ payloadOk=(typeof payload==='string'&&!!payload)||
      (!!payload&&typeof payload==='object'&&!Array.isArray(payload)); }
    catch(e){ payloadOk=false; } // G45 revoked proxy: fixed wording
    if(!payloadOk)
      throw new TypeError('queue payload must be a non-empty string or an object');
    let optsOk=false;
    try{ optsOk=!!opts&&typeof opts==='object'&&!Array.isArray(opts); }
    catch(e){ optsOk=false; }
    if(!optsOk)
      throw new TypeError('queue enqueue options must be an object');
    const id=opt(opts,'id'); // G35 getter throw = generate
    let serialized;
    try{ serialized=JSON.stringify(payload); }catch(e){ serialized=undefined; }
    if(serialized===undefined) throw new TypeError('payload must be JSON-serializable');
    // G45: a toJSON that swaps the payload for a scalar/array must
    // not land on disk -- re-check the serialized shape before
    // _mutate, zero mutation on rejection.
    let payloadValue;
    try{ payloadValue=JSON.parse(serialized); }catch(e){ payloadValue=undefined; }
    if(!((typeof payloadValue==='string'&&payloadValue)||
         (payloadValue&&typeof payloadValue==='object'&&!Array.isArray(payloadValue))))
      throw new TypeError('queue payload must be a non-empty string or an object');
    // id contract (G11, tightened G51): undefined generates a
    // UUID, a UUID string is accepted as-is, anything else
    // (123, object, null, '', 0, non-UUID string) is a TypeError
    // thrown BEFORE _mutate so a poison id never reaches disk.
    if(id!==undefined&&(typeof id!=='string'||!UUID_RE.test(id)))
      throw new TypeError('queue id must be a UUID');
    const itemId=id===undefined?crypto.randomUUID():id;
    return this._mutate(()=>{
      // G51: same id + same payload idempotent; same id +
      // different payload (queued or dead) QUEUE_ID_CONFLICT
      // with zero mutation, checked before the caps.
      const existing=this.items.find(i=>i.id===itemId);
      if(existing){
        if(payloadEq(existing.payload,payloadValue))
          return clone(existing);
        throw conflictError();
      }
      const deadItem=this.dead.find(i=>i.id===itemId);
      if(deadItem&&!payloadEq(deadItem.payload,payloadValue))
        throw conflictError();
      if(this.items.length>=this.max){
        const err=new Error('offline queue full (max '+this.max+')');
        err.code='QUEUE_FULL'; throw err;
      }
      const item={id:itemId,payload:payloadValue,attempts:0,
        enqueuedAt:new Date().toISOString(),lastAttemptAt:null,nextRetryAt:null};
      // Byte cap mirrors the count cap: refuse the new item whole
      // (QUEUE_FULL, zero mutation) rather than evicting queued mail.
      const bytes=this.items.reduce((n,i)=>n+itemBytes(i),0)+itemBytes(item);
      if(bytes>this.maxBytes){
        const err=new Error('offline queue full (bytes '+bytes+' > maxBytes '+this.maxBytes+')');
        err.code='QUEUE_FULL'; throw err;
      }
      this.dead=this.dead.filter(i=>i.id!==itemId);
      this.items.push(item); this._persist();
      return clone(item);
    });
  }
  // G49: atomic multi-enqueue in ONE lock+load+persist: every entry
  // is pre-validated and both caps are checked for the whole batch
  // before any mutation, so a failure lands zero items (never a
  // partial batch a caller might re-send direct and duplicate).
  enqueueMany(entries,checkBatch){
    if(!Array.isArray(entries)||!entries.length)
      throw new TypeError('queue enqueueMany entries must be a non-empty array');
    const prepared=entries.map((entry)=>{
      let payload,id;
      try{ payload=entry&&entry.payload; id=entry&&entry.id; }
      catch{ throw new TypeError('queue enqueueMany entry unreadable'); }
      let payloadOk=false;
      try{ payloadOk=(typeof payload==='string'&&!!payload)||
        (!!payload&&typeof payload==='object'&&!Array.isArray(payload)); }
      catch{ payloadOk=false; }
      if(!payloadOk)
        throw new TypeError('queue payload must be a non-empty string or an object');
      let serialized;
      try{ serialized=JSON.stringify(payload); }catch{ serialized=undefined; }
      if(serialized===undefined) throw new TypeError('payload must be JSON-serializable');
      let reparsed;
      try{ reparsed=JSON.parse(serialized); }catch{ reparsed=undefined; }
      if(!((typeof reparsed==='string'&&reparsed)||
           (reparsed&&typeof reparsed==='object'&&!Array.isArray(reparsed))))
        throw new TypeError('queue payload must be a non-empty string or an object');
      if(id!==undefined&&(typeof id!=='string'||!UUID_RE.test(id)))
        throw new TypeError('queue id must be a UUID');
      return {id:id===undefined?crypto.randomUUID():id,payload:reparsed};
    });
    const seen=new Map();
    for(const e of prepared){
      if(seen.has(e.id)){
        // G51: duplicate id in one batch -- different payload is
        // QUEUE_ID_CONFLICT, same payload keeps the G49 duplicate
        // TypeError; either way zero items land.
        if(!payloadEq(seen.get(e.id),e.payload)) throw conflictError();
        throw new TypeError('queue enqueueMany duplicate id');
      }
      seen.set(e.id,e.payload);
    }
    return this._mutate(()=>{
      // G51: conflict against queued/dead checked for the whole
      // batch before caps or any mutation (atomic, zero change).
      // Scan each list once, indexing only ids in this batch.
      const queued=new Map();
      for(const item of this.items){
        if(!seen.has(item.id)) continue;
        if(!payloadEq(item.payload,seen.get(item.id))) throw conflictError();
        queued.set(item.id,item);
      }
      for(const item of this.dead){
        if(seen.has(item.id)&&!payloadEq(item.payload,seen.get(item.id)))
          throw conflictError();
      }
      const fresh=prepared.filter(e=>!queued.has(e.id));
      if(this.items.length+fresh.length>this.max){
        const err=new Error('offline queue full (max '+this.max+')');
        err.code='QUEUE_FULL'; throw err;
      }
      const now=new Date().toISOString();
      const newItems=fresh.map(e=>({id:e.id,payload:e.payload,attempts:0,
        enqueuedAt:now,lastAttemptAt:null,nextRetryAt:null}));
      const bytes=this.items.reduce((n,i)=>n+itemBytes(i),0)+
        newItems.reduce((n,i)=>n+itemBytes(i),0);
      if(bytes>this.maxBytes){
        const err=new Error('offline queue full (bytes '+bytes+' > maxBytes '+this.maxBytes+')');
        err.code='QUEUE_FULL'; throw err;
      }
      if(newItems.length){
        // Recheck the room epoch under the same lock as the append.
        if(checkBatch) checkBatch(this.items);
        const priorDead=this.dead, priorSize=this.items.length;
        this.dead=this.dead.filter(i=>!seen.has(i.id));
        for(const item of newItems){
          this.items.push(item);
          queued.set(item.id,item);
        }
        try{ this._persist(); }
        catch(e){
          // On the first write ENOENT readers retain the memory copy.
          // Never expose an uncommitted batch through list()/peek().
          this.items.length=priorSize;
          this.dead=priorDead;
          throw e;
        }
      }
      return prepared.map(e=>clone(queued.get(e.id)));
    });
  }
  peek(){ this._load(); return this.items.length?clone(this.items[0]):null; }
  list(){ this._load(); return clone(this.items); }
  deadLetters(){ this._load(); return clone(this.dead); }
  // Remove and return the head item, or the item with the given id.
  // Returns null when there is nothing (matching) to remove. ack(id) is
  // the same operation, named for the send path: call it once the peer
  // ACKs, so an acked message is never resent after a restart.
  dequeue(id){
    return this._mutate(()=>{
      const idx=id===undefined?0:this.items.findIndex(i=>i.id===id);
      if(idx<0||idx>=this.items.length) return null;
      const [item]=this.items.splice(idx,1); this._persist();
      return clone(item);
    });
  }
  ack(id){ return this.dequeue(id); }
  // Move an item straight to dead letters without burning retries:
  // for poison items that can never be delivered (e.g. a malformed
  // payload), so one bad item cannot block the FIFO forever. Returns
  // the dropped item, or null when no item matches.
  drop(id){
    return this._mutate(()=>{
      const idx=id===undefined?0:this.items.findIndex(i=>i.id===id);
      if(idx<0||idx>=this.items.length) return null;
      const [item]=this.items.splice(idx,1);
      this.dead.push(item); this._trimDead();
      this._persist();
      return clone(item);
    });
  }
  // Record a failed send attempt for an item (head when id omitted):
  // increments its retry counter and sets nextRetryAt with exponential
  // backoff (1s,2s,4s,... cap 60s). Once attempts reaches maxRetries
  // the item moves to dead letters (kept on disk, inspectable via
  // deadLetters(), not silently lost). Returns {item,dropped}, or
  // null if no matching item (e.g. another process already acked it).
  recordFailure(id,retain=false){
    return this._mutate(()=>{
      const idx=id===undefined?0:this.items.findIndex(i=>i.id===id);
      if(idx<0||idx>=this.items.length) return null;
      const item=this.items[idx];
      item.attempts+=1;
      const now=Date.now();
      item.lastAttemptAt=new Date(now).toISOString();
      item.nextRetryAt=new Date(now+Math.min(1000*2**(item.attempts-1),60000)).toISOString();
      // A key distribution is a FIFO barrier. Keep it in place at
      // exhaustion so a later message cannot overtake it.
      const dropped=!retain&&item.attempts>=this.maxRetries;
      if(dropped){
        this.items.splice(idx,1);
        this.dead.push(item); this._trimDead();
      }
      this._persist();
      return {item:clone(item),dropped};
    });
  }
  // Dead letters share the count cap and get the same byte cap,
  // trimming oldest first; keep at least one so a single oversize
  // legacy item is not deleted by the act of dead-lettering it.
  _trimDead(){
    while(this.dead.length>1&&(this.dead.length>this.max||
      this.dead.reduce((n,i)=>n+itemBytes(i),0)>this.maxBytes))
      this.dead.shift();
  }
  clear(){ this._mutate(()=>{ this.items=[]; this.dead=[]; this._persist(); }); }
}
module.exports={OfflineQueue,DEFAULT_MAX_BYTES};
