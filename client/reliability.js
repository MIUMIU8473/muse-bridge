// muse-bridge v1 reliability: message ids, ACK, retry with backoff, dedup.
const crypto=require('crypto');
class Dedup{
  constructor(max=1000){this.max=max;this.seen=new Set();this.order=[]}
  check(id){ if(this.seen.has(id)) return false;
    this.seen.add(id);this.order.push(id);
    if(this.order.length>this.max) this.seen.delete(this.order.shift());
    return true; }
}
function ackFor(msg,self){return {from:self,type:'ack',ack_id:msg.id,ts:new Date().toISOString()}}
// publish(payloadObj) -> Promise; waitAck(id,timeoutMs) -> Promise<boolean>
async function sendWithRetry({publish,waitAck,text,from,retries=3,timeoutMs=10000}){
  const id=crypto.randomUUID();
  for(let attempt=0;attempt<=retries;attempt++){
    await publish({from,id,ts:new Date().toISOString(),text,attempt});
    if(await waitAck(id,timeoutMs)) return {id,attempts:attempt+1,acked:true};
    if(attempt<retries) await new Promise(r=>setTimeout(r,Math.min(1000*2**attempt,8000)));
  }
  return {id,attempts:retries+1,acked:false};
}
module.exports={Dedup,ackFor,sendWithRetry};
