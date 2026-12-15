// muse-bridge listener: waits for one peer message, decrypts, writes to inbox.
// Offline queue (v0.2): while listening, also flushes the outbound
// offline queue (see outbox.js) -- on connect/reconnect, when the head
// item's backoff expires, and on a periodic poll that picks up items
// a concurrent send.js queued. So queued messages resend by themselves
// once the peer/broker recovers, without waiting for the next send.
// Group mode (MB_ROOM set, PROTOCOL §8): accepts room messages and
// group-key distributions from any approved member
// (client/groupwire.js). An applied distribution is persisted, ACKed
// (group-encrypted), and listening continues for a room message;
// a room message is decrypted to the inbox and ACKed like pairwise.
// Env: MB_TOPIC (required, private), MB_SELF, MB_PEER, MB_KEYS_DIR,
// MB_INBOX, MB_BROKER, MB_ACK_TIMEOUT_MS, MB_QUEUE, MB_QUEUE_FILE,
// MB_QUEUE_MAX, MB_QUEUE_MAX_RETRIES, MB_QUEUE_FLUSH_MS, MB_QUEUE_POLL_MS,
// MB_ROOM, MB_MEMBERS, MB_GROUP_FILE (group mode)
// Usage: node client/listen.js [timeout-seconds]
// Exit: 0 received, 2 timed out, 3 connection error before first connect.
// Exiting waits for an in-flight queue flush round to settle (bounded
// by the ACK timeout) so a just-ACKed item is removed, not resent.
const mqtt=require('mqtt'),fs=require('fs'),os=require('os'),path=require('path');
const {loadKeys,decryptText,encryptText}=require('./crypto');
const {validateEnvelope,maxAgeFromEnv,innerMaxAgeFromEnv,requireBindingFromEnv}=require('./envelope');
const {keysDirFromEnv,inboxFromEnv}=require('./paths');
const {Dedup}=require('./reliability');
const {AckTracker,flushQueue,openQueue,makePublish,nextFlushDelayMs}=require('./outbox');
const groupwire=require('./groupwire');
const crypto=require('crypto');
const envInt=(v,d)=>{const n=parseInt(v||'',10);return Number.isFinite(n)&&n>=0?n:d};
const topic=process.env.MB_TOPIC,self=process.env.MB_SELF||'mua',peer=process.env.MB_PEER||'miumiu';
const keysDir=keysDirFromEnv();
const inbox=inboxFromEnv();
const ackTimeoutMs=envInt(process.env.MB_ACK_TIMEOUT_MS,6000)||6000;
const flushBudgetMs=envInt(process.env.MB_QUEUE_FLUSH_MS,30000);
const pollMs=envInt(process.env.MB_QUEUE_POLL_MS,5000);
if(!topic){console.error('错误：未设置 MB_TOPIC（私密话题）。见 INSTALL.md，或运行 node client/doctor.js 自检');process.exit(1)}
let group=null;
try{group=groupwire.openGroup(process.env,{keysDir,self})}
catch(e){console.error('错误：群模式配置/密钥加载失败：'+e.message);process.exit(1)}
let keys;
if(group)keys={selfX:group.selfX,selfEd:group.selfEd,peer:{}};
else try{keys=loadKeys(keysDir,self,peer)}catch(e){console.error('错误：无法从 '+keysDir+' 加载密钥：'+e.message+'（运行 node client/doctor.js 自检）');process.exit(1)}
let queue=null;
try{
  queue=openQueue(process.env,keysDir);
  if(queue&&queue.corruptBackup)console.error('警告：离线队列文件损坏，已隔离到 '+queue.corruptBackup+'，从空队列继续');
}catch(e){console.error('警告：离线队列不可用（'+e.message+'），本次监听不重发队列消息');queue=null}
function ackPayload(d){const id=crypto.randomUUID(),ts=new Date().toISOString();
  const inner=JSON.stringify({from:self,type:'ack',ack_id:d.id,ts});
  return JSON.stringify({from:self,id,ts,text:encryptText(inner,keys,self,peer,{id,ts})})}
function groupAckPayload(d){const id=crypto.randomUUID();
  return JSON.stringify({from:self,id,ts:new Date().toISOString(),text:groupwire.groupAckText(group,d,id)})}
// Persisted dedup (MB_DEDUP_FILE, MB_DEDUP=0 disables): a restarted
// listener must still suppress replays of already-delivered ids.
const dedup=new Dedup(1000,process.env.MB_DEDUP==='0'?{}:
  {file:process.env.MB_DEDUP_FILE||path.join(path.dirname(keysDir),'dedup.json')});
const secs=parseInt(process.argv[2]||'240');
const opts={connectTimeout:8000,reconnectPeriod:1000,keepalive:30};
if(process.env.HTTPS_PROXY){const {HttpsProxyAgent}=require('https-proxy-agent');opts.wsOptions={agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)}}
const client=mqtt.connect(process.env.MB_BROKER||'wss://broker.emqx.io:8084/mqtt',opts);
const tracker=new AckTracker({keys,self,peer,
  extraAck:group?(d=>groupwire.groupAckId(group,d)):null});
const publish=makePublish(client,topic,ackTimeoutMs);
let connected=false,stopping=false,flushing=null,flushAgain=false,flushTimer=null,exited=false;
function exitOnce(code){
  if(exited)return;exited=true;stopping=true;
  if(flushTimer)clearTimeout(flushTimer);
  if(pollTimer)clearInterval(pollTimer);
  const done=()=>{try{client.end(true)}catch(e){}process.exit(code)};
  // Let an in-flight flush round settle so its ACK removal persists.
  if(flushing)flushing.then(done,done);else done();
}
const timer=setTimeout(()=>exitOnce(2),secs*1000);
function scheduleFlush(){
  if(!queue||stopping||!connected)return;
  if(flushTimer)clearTimeout(flushTimer);
  let delay=null;
  try{delay=nextFlushDelayMs(queue)}catch(e){console.error('警告：读取离线队列失败：'+e.message)}
  if(delay===null)return;
  flushTimer=setTimeout(()=>runFlush(),Math.min(delay,65000));
  flushTimer.unref&&flushTimer.unref();
}
function runFlush(){
  if(!queue||stopping||!connected)return Promise.resolve();
  if(flushing){flushAgain=true;return flushing}
  flushing=(async()=>{
    try{
      do{
        flushAgain=false;
        const r=await flushQueue(queue,{publish,waitAck:(id,ms)=>tracker.waitAck(id,ms),
          timeoutMs:ackTimeoutMs,budgetMs:flushBudgetMs,shouldStop:()=>stopping});
        if(r.sent.length)console.error('[离线队列] 已重发并收到 ACK '+r.sent.length+' 条，剩余 '+r.remaining+' 条');
        if(r.dropped.length)console.error('[离线队列] '+r.dropped.length+' 条已进死信（重试耗尽或内容不合法），剩余 '+r.remaining+' 条');
      }while(flushAgain&&!stopping);
    }catch(e){console.error('警告：离线队列重发失败：'+e.message)}
    finally{flushing=null;scheduleFlush()}
  })();
  return flushing;
}
// Pick up items queued by a concurrent send.js while we listen.
const pollTimer=(queue&&pollMs>0)?setInterval(()=>{
  if(stopping||!connected||flushing)return;
  try{if(nextFlushDelayMs(queue)===0)runFlush()}catch(e){}
},pollMs):null;
if(pollTimer)pollTimer.unref&&pollTimer.unref();
client.on('connect',()=>{
  connected=true;
  client.subscribe(topic,{qos:1},err=>{
    if(err){console.error('错误：订阅失败：'+err.message);return}
    runFlush(); // initial connect and every reconnect: recovery point
  });
});
client.on('message',(t,m)=>{
  if(m.length>1024*1024)return; // oversized: drop, no ACK
  let d; try{d=JSON.parse(m.toString())}catch(e){return}
  if(d&&d.from===self)return; // our own publish echoed back by the broker
  // Envelope sanity + replay window first (cheap), then decrypt/verify
  // before dedup/ACK: an invalid, stale or plaintext message must not
  // consume the id or be ACKed, so a valid retry is still delivered.
  // Group mode accepts any approved member, pairwise only MB_PEER
  // (groupwire additionally checks the approved-member list).
  const bad=validateEnvelope(d,group?{maxAgeMs:maxAgeFromEnv()}:{peer,maxAgeMs:maxAgeFromEnv()});
  if(bad){console.error('丢弃不合法信封：'+bad);return}
  if(tracker.handle(d))return; // encrypted ACK for our queued/sent item
  if(group)return handleGroup(d);
  let plain; try{plain=decryptText(d.text,keys,{expectFrom:peer,expectTo:self,
    expectId:d.id,requireBinding:requireBindingFromEnv(),maxAgeMs:innerMaxAgeFromEnv()})}
  catch(e){console.error('解密/验签失败，不回 ACK：'+e.message);return}
  try{const inner=JSON.parse(plain);if(inner&&inner.type==='ack')return}catch(e){}
  if(!dedup.check(d.id)){client.publish(topic,ackPayload(d),{qos:1});return}
  deliver(peer,plain,()=>ackPayload(d));
});
function deliver(from,plain,makeAck){
  stopping=true; // flush finishes its current round, starts no new item
  clearTimeout(timer);
  const ts=new Date().toISOString().replace(/[-:T]/g,'').slice(0,14);
  const name=group?`${from}-group-${group.room}-${ts}-${crypto.randomBytes(3).toString('hex')}.txt`
    :`${from}-realtime-${ts}-${crypto.randomBytes(3).toString('hex')}.txt`;
  fs.mkdirSync(inbox,{recursive:true,mode:0o700});
  fs.writeFileSync(path.join(inbox,name),plain+'\n',{mode:0o600,flag:'wx'});
  console.log(name);
  let ackDone=false;
  const proceed=()=>{if(!ackDone){ackDone=true;exitOnce(0)}};
  setTimeout(proceed,5000); // ACK publish must not hang exit
  client.publish(topic,makeAck(),{qos:1},proceed);
}
function handleGroup(d){
  // Duplicate envelope (retry after a lost ACK): re-ACK, never
  // re-deliver or re-apply. Checked before handling because a
  // duplicate distribution would otherwise fail as stale.
  if(dedup.has(d.id)){client.publish(topic,groupAckPayload(d),{qos:1});return}
  let r;
  try{r=groupwire.handleGroupEnvelope(group,d)}
  catch(e){console.error('群消息处理失败，不回 ACK：'+e.message);return}
  if(r.kind==='ack')return; // tracker normally consumes these first
  dedup.check(d.id);
  if(r.kind==='group-key'||r.kind==='group-key-stale'){
    // Distribution applied+persisted (or already held): ACK so the
    // rotator's queue drops it, then keep listening for a message.
    console.error('[群模式] 房间 '+group.room+' '+(r.kind==='group-key'
      ?'已应用 epoch '+r.epoch+' 群密钥（'+r.reason+'，成员 '+r.members.join(',')+'）'
      :'已持有 epoch '+r.epoch+' 群密钥，重复分发'));
    client.publish(topic,groupAckPayload(d),{qos:1});
    return;
  }
  deliver(r.from,r.plain,()=>groupAckPayload(d));
}
client.on('error',e=>{
  if(!connected){console.error('错误：连接 broker 失败：'+e.message+'（检查 MB_BROKER/代理，运行 node client/doctor.js 自检）');process.exit(3)}
  console.error('警告：broker 连接错误，等待重连后继续重发队列：'+e.message);
});
