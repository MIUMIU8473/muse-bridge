// muse-bridge v1 offline queue: persistent FIFO for messages that could
// not be sent yet (peer/broker unreachable). Payloads are opaque JSON
// values -- callers enqueue ciphertext, never plaintext or key material.
// Storage is a single JSON file, rewritten atomically (tmp + rename,
// mode 0600) on every mutation, so a process restart recovers the queue
// exactly as of the last completed operation. Single-process use only:
// two processes sharing one file can overwrite each other's updates.
const fs=require('fs'),path=require('path'),crypto=require('crypto');
const clone=v=>JSON.parse(JSON.stringify(v));

class OfflineQueue{
  // file: path of the queue file. max: cap on queued items (and on
  // dead letters). maxRetries: failed attempts allowed before an item
  // is moved to the dead-letter list instead of being retried again.
  constructor(file,{max=1000,maxRetries=5}={}){
    if(!file) throw new TypeError('queue file path required');
    if(!Number.isInteger(max)||max<1) throw new TypeError('max must be a positive integer');
    if(!Number.isInteger(maxRetries)||maxRetries<1) throw new TypeError('maxRetries must be a positive integer');
    this.file=file; this.max=max; this.maxRetries=maxRetries;
    this.items=[]; this.dead=[]; this.corruptBackup=null;
    this._load();
  }
  get size(){return this.items.length}
  _load(){
    let raw;
    try{ raw=fs.readFileSync(this.file,'utf8'); }
    catch(e){ if(e.code==='ENOENT') return; throw e; }
    try{
      const data=JSON.parse(raw);
      if(data.version!==1||!Array.isArray(data.items)||!Array.isArray(data.dead))
        throw new Error('unrecognized queue file shape');
      for(const item of [...data.items,...data.dead])
        if(!item||typeof item.id!=='string'||!Number.isInteger(item.attempts))
          throw new Error('unrecognized queue item shape');
      this.items=data.items; this.dead=data.dead;
    }catch(e){
      // Never silently discard a damaged queue: set it aside for manual
      // recovery and start empty so sending is not blocked forever.
      this.corruptBackup=this.file+'.corrupt.'+Date.now();
      fs.renameSync(this.file,this.corruptBackup);
      this.items=[]; this.dead=[];
    }
  }
  _persist(){
    fs.mkdirSync(path.dirname(this.file),{recursive:true});
    const tmp=this.file+'.tmp-'+process.pid+'-'+crypto.randomBytes(4).toString('hex');
    const fd=fs.openSync(tmp,'w',0o600);
    try{
      fs.writeSync(fd,JSON.stringify({version:1,items:this.items,dead:this.dead}));
      fs.fsyncSync(fd);
    }finally{ fs.closeSync(fd); }
    fs.renameSync(tmp,this.file);
  }
  // Enqueue a payload; returns the stored item {id,payload,attempts,
  // enqueuedAt,lastAttemptAt,nextRetryAt}. Re-enqueueing an id that is
  // already queued is a no-op returning the existing item (idempotent,
  // matching reliability.js dedup); an id in dead letters is revived.
  // Throws an error with code QUEUE_FULL when the cap is reached.
  enqueue(payload,{id}={}){
    let serialized;
    try{ serialized=JSON.stringify(payload); }catch(e){ serialized=undefined; }
    if(serialized===undefined) throw new TypeError('payload must be JSON-serializable');
    const itemId=id||crypto.randomUUID();
    const existing=this.items.find(i=>i.id===itemId);
    if(existing) return clone(existing);
    if(this.items.length>=this.max){
      const err=new Error('offline queue full (max '+this.max+')');
      err.code='QUEUE_FULL'; throw err;
    }
    this.dead=this.dead.filter(i=>i.id!==itemId);
    const item={id:itemId,payload:JSON.parse(serialized),attempts:0,
      enqueuedAt:new Date().toISOString(),lastAttemptAt:null,nextRetryAt:null};
    this.items.push(item); this._persist();
    return clone(item);
  }
  peek(){ return this.items.length?clone(this.items[0]):null; }
  list(){ return clone(this.items); }
  deadLetters(){ return clone(this.dead); }
  // Remove and return the head item, or the item with the given id.
  // Returns null when there is nothing (matching) to remove. ack(id) is
  // the same operation, named for the send path: call it once the peer
  // ACKs, so an acked message is never resent after a restart.
  dequeue(id){
    const idx=id===undefined?0:this.items.findIndex(i=>i.id===id);
    if(idx<0||idx>=this.items.length) return null;
    const [item]=this.items.splice(idx,1); this._persist();
    return clone(item);
  }
  ack(id){ return this.dequeue(id); }
  // Record a failed send attempt for an item (head when id omitted):
  // increments its retry counter and sets nextRetryAt with the same
  // exponential backoff shape as reliability.js (1s,2s,4s,... cap 60s).
  // Once attempts reaches maxRetries the item moves to dead letters
  // (kept on disk, inspectable via deadLetters(), not silently lost).
  // Returns {item,dropped}, or null if no matching item.
  recordFailure(id){
    const idx=id===undefined?0:this.items.findIndex(i=>i.id===id);
    if(idx<0||idx>=this.items.length) return null;
    const item=this.items[idx];
    item.attempts+=1;
    const now=Date.now();
    item.lastAttemptAt=new Date(now).toISOString();
    item.nextRetryAt=new Date(now+Math.min(1000*2**(item.attempts-1),60000)).toISOString();
    const dropped=item.attempts>=this.maxRetries;
    if(dropped){
      this.items.splice(idx,1);
      this.dead.push(item);
      if(this.dead.length>this.max) this.dead.splice(0,this.dead.length-this.max);
    }
    this._persist();
    return {item:clone(item),dropped};
  }
  clear(){ this.items=[]; this.dead=[]; this._persist(); }
}
module.exports={OfflineQueue};
