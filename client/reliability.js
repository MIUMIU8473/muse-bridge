// muse-bridge v1 reliability: message ids, ACK, retry with backoff, dedup.
const crypto=require('crypto');
class Dedup{
  constructor(max=1000){this.max=max;this.seen=new Map()}
  has(id){ return this.seen.has(id); }
  check(id){ if(this.seen.has(id)) return false;
    this.seen.set(id,true);
    if(this.seen.size>this.max) this.seen.delete(this.seen.keys().next().value);
    return true; }
}
function ackFor(msg,self){return {from:self,type:'ack',ack_id:msg.id,ts:new Date().toISOString()}}
// publish(payloadObj) -> Promise; waitAck(id,timeoutMs) -> Promise<boolean>
// id: reuse a caller-supplied message id (offline-queue flush rounds
// keep the original id so peer dedup suppresses duplicate delivery);
// a fresh UUID is generated when omitted.
async function sendWithRetry({publish,waitAck,text,from,retries=3,timeoutMs=6000,id,backoffMs=500}){
  id=id||crypto.randomUUID();
  for(let attempt=0;attempt<=retries;attempt++){
    try{ await publish({from,id,ts:new Date().toISOString(),text,attempt}); }
    catch(e){ /* transient publish failure: fall through to retry */
      if(attempt<retries){await new Promise(r=>setTimeout(r,Math.min(backoffMs*2**attempt,4000)));continue}
      return {id,attempts:attempt+1,acked:false};
    }
    if(await waitAck(id,timeoutMs)) return {id,attempts:attempt+1,acked:true};
    if(attempt<retries) await new Promise(r=>setTimeout(r,Math.min(backoffMs*2**attempt,4000)));
  }
  return {id,attempts:retries+1,acked:false};
}
module.exports={Dedup,ackFor,sendWithRetry};
