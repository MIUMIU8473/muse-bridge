// muse-bridge sender: reads plaintext from stdin, encrypts, publishes via MQTT/WSS.
// Offline queue (v0.2): the ciphertext is enqueued write-ahead before
// publishing and removed only on the peer's encrypted ACK, so a dead
// broker / offline peer / crash leaves it queued for automatic resend
// (by this process's flush, a later send, or listen.js) instead of lost.
// Older queued messages flush first, FIFO, before the new one.
// Stdout/exit: 'acked'/0 delivered; 'queued'/4 persisted, not yet ACKed;
// 'no-ack'/4 only when queueing is disabled (MB_QUEUE=0) or unavailable.
// Env: MB_TOPIC (required, private), MB_SELF, MB_PEER, MB_KEYS_DIR,
// MB_BROKER, MB_ACK_TIMEOUT_MS, MB_CONNECT_TIMEOUT_MS, MB_QUEUE,
// MB_QUEUE_FILE, MB_QUEUE_MAX, MB_QUEUE_MAX_RETRIES, MB_QUEUE_FLUSH_MS
const mqtt=require('mqtt'),fs=require('fs'),crypto=require('crypto');
const {loadKeys,encryptText}=require('./crypto');
const {sendWithRetry}=require('./reliability');
const {AckTracker,flushQueue,enqueueMessage,openQueue,makePublish}=require('./outbox');
const t0=Date.now(),timing=process.env.MB_TIMING==='1';
const logT=n=>{if(timing)console.error('[耗时] '+n+' '+(Date.now()-t0)+'ms')};
const envInt=(v,d)=>{const n=parseInt(v||'',10);return Number.isFinite(n)&&n>0?n:d};
const topic=process.env.MB_TOPIC,self=process.env.MB_SELF||'mua',peer=process.env.MB_PEER||'miumiu';
const keysDir=process.env.MB_KEYS_DIR||(require('os').homedir()+'/workspace/muse-bridge-shared/keys');
const ackTimeoutMs=envInt(process.env.MB_ACK_TIMEOUT_MS,6000);
const connectTimeoutMs=envInt(process.env.MB_CONNECT_TIMEOUT_MS,10000);
const flushBudgetMs=envInt(process.env.MB_QUEUE_FLUSH_MS,30000);
if(!topic){console.error('错误：未设置 MB_TOPIC（私密话题）。见 INSTALL.md，或运行 node client/doctor.js 自检');process.exit(1)}
let keys;try{keys=loadKeys(keysDir,self,peer)}catch(e){console.error('错误：无法从 '+keysDir+' 加载密钥：'+e.message+'（运行 node client/doctor.js 自检）');process.exit(1)}
const input=fs.readFileSync(0,'utf8');if(input.length>512*1024){console.error('错误：消息太大（上限 512KB）');process.exit(1)}
const text=encryptText(input,keys,self,peer);
const id=crypto.randomUUID();
// Write-ahead enqueue. If the queue is disabled, full, or broken, fall
// back to a direct one-shot send rather than not sending at all.
let queue=null,queued=false;
try{
  queue=openQueue(process.env,keysDir);
  if(queue){
    if(queue.corruptBackup)console.error('警告：离线队列文件损坏，已隔离到 '+queue.corruptBackup+'，从空队列继续');
    enqueueMessage(queue,{id,from:self,to:peer,text});
    queued=true;
  }
}catch(e){
  console.error('警告：离线队列不可用（'+e.message+'），改为直接发送，失败不入队');
  queue=null;queued=false;
}
const opts={connectTimeout:8000,reconnectPeriod:1000,keepalive:30};
if(process.env.HTTPS_PROXY){const {HttpsProxyAgent}=require('https-proxy-agent');opts.wsOptions={agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)}}
const client=mqtt.connect(process.env.MB_BROKER||'wss://broker.emqx.io:8084/mqtt',opts);
const tracker=new AckTracker({keys,self,peer,onAck:()=>logT('收到 ACK')});
const publish=makePublish(client,topic,ackTimeoutMs);
const waitAck=(ackId,ms)=>tracker.waitAck(ackId,ms);
let finished=false,lastError=null;
function finish(acked,reason,fatal){
  if(finished)return;finished=true;
  // A concurrent listen.js flush may have delivered+acked our item.
  if(!acked&&queued&&queue){
    try{
      const stillQueued=queue.list().some(i=>i.id===id);
      const dead=queue.deadLetters().some(i=>i.id===id);
      if(!stillQueued&&!dead)acked=true;
      if(dead)queued=false;
    }catch(e){}
  }
  try{client.end(true)}catch(e){}
  if(acked){console.log('acked');process.exit(0)}
  if(queued){
    console.error('未收到 ACK，消息已入离线队列，将自动重发'+(reason?'（'+reason+'）':''));
    console.log('queued');process.exit(4);
  }
  if(reason)console.error('错误：'+reason+'（检查 MB_BROKER/代理，运行 node client/doctor.js 自检）');
  if(fatal)process.exit(1); // pre-v0.2 connection-failure exit code
  console.log('no-ack');process.exit(4);
}
// Safety net only: connect budget + flush budget + one full retry
// round for the new message + slack. Normal paths finish far sooner.
const safety=setTimeout(()=>finish(false,'发送超时',true),
  connectTimeoutMs+flushBudgetMs+4*ackTimeoutMs+10000);
safety.unref&&safety.unref();
client.on('message',(t,m)=>{
  if(m.length>1024*1024)return;
  let d;try{d=JSON.parse(m.toString())}catch(e){return}
  tracker.handle(d); // only encrypted signed inner ACKs count
});
client.on('error',e=>{lastError=e}); // reconnectPeriod retries; connect deadline decides
const connectTimer=setTimeout(()=>finish(false,'连接 broker 超时'+(lastError?'：'+lastError.message:''),true),connectTimeoutMs);
client.once('connect',()=>{
  clearTimeout(connectTimer);logT('连接 broker');
  client.subscribe(topic,{qos:1},async err=>{
    if(err)return finish(false,'订阅失败：'+err.message,true);
    logT('订阅完成');
    try{
      if(queue&&queued){
        // Older queued items get one attempt per flush round; the new
        // message keeps the full retry count it had pre-v0.2.
        const r=await flushQueue(queue,{publish,waitAck,timeoutMs:ackTimeoutMs,
          budgetMs:flushBudgetMs,retriesForItem:item=>item.id===id?3:0});
        if(r.dropped.length)console.error('警告：'+r.dropped.length+' 条队列消息已进死信（重试耗尽或内容不合法），见队列文件 deadLetters');
        if(r.sent.includes(id))return finish(true);
        if(r.dropped.includes(id)){queued=false;return finish(false,'消息已进死信，未送达')}
        return finish(false);
      }
      const r=await sendWithRetry({id,text,from:self,timeoutMs:ackTimeoutMs,publish,waitAck});
      finish(r.acked);
    }catch(e){finish(false,e.message)}
  });
});
