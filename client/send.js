// muse-bridge sender: reads plaintext from stdin, encrypts, publishes via MQTT/WSS.
// Offline queue (v0.2): the ciphertext is enqueued write-ahead before
// publishing and removed only on the peer's encrypted ACK, so a dead
// broker / offline peer / crash leaves it queued for automatic resend
// (by this process's flush, a later send, or listen.js) instead of lost.
// Older queued messages flush first, FIFO, before the new one.
// Group mode (MB_ROOM set, PROTOCOL §8): the message is encrypted
// under the room's current epoch key (client/groupwire.js). A rotation
// distribution, when one is due/requested, is enqueued and published
// FIFO before the message; empty stdin + MB_GROUP_ROTATE is
// rotate-only. The first verified ACK from any approved member counts.
// Stdout/exit: 'acked'/0 delivered; 'queued'/4 persisted, not yet ACKed;
// 'no-ack'/4 only when queueing is disabled (MB_QUEUE=0) or unavailable.
// Env: MB_TOPIC (required, private), MB_SELF, MB_PEER, MB_KEYS_DIR,
// MB_BROKER, MB_ACK_TIMEOUT_MS, MB_CONNECT_TIMEOUT_MS, MB_QUEUE,
// MB_QUEUE_FILE, MB_QUEUE_MAX, MB_QUEUE_MAX_RETRIES, MB_QUEUE_FLUSH_MS,
// MB_READ_RECEIPTS (listen/send-read; receipts seen here are logged,
// group 已读人数 counted, never ACKed),
// MB_ROOM, MB_MEMBERS, MB_GROUP_FILE, MB_GROUP_ROTATE,
// MB_GROUP_AUTO_ROTATE (group mode, see client/groupwire.js)
// No CLI parameters: an argument (e.g. --group) must fail loudly,
// never be silently ignored while the message goes pairwise.
if(process.argv.length>2){console.error('错误：send.js 不接受参数（'+(process.argv.length-2)+' 个）。用法: echo msg | node client/send.js（正文走 stdin，群发用 daemon.js send --group 或 MB_ROOM 群模式）');process.exit(1)}
const mqtt=require('mqtt'),fs=require('fs'),crypto=require('crypto');
const {loadKeysMulti,peersFromEnv,keysForPeer,encryptText}=require('./crypto');
const visibility=require('./visibility');
const {sendWithRetry}=require('./reliability');
const {AckTracker,flushQueue,enqueueMessages,openQueue,makePublish}=require('./outbox');
const groupwire=require('./groupwire');
const {ReadTracker,readLogLine}=require('./read');
const {keysDirFromEnv}=require('./paths');
const sentLogFor=(keysDir)=>require('./sent-log').makeSentLogger(process.env,keysDir);
const t0=Date.now();
const logT=n=>{if(timing)console.error('[耗时] '+n+' '+(Date.now()-t0)+'ms')};
const {envInt:strictEnvInt,envBool}=require('./env-int');const envInt=(name,d)=>strictEnvInt(process.env,name,d,{min:1});const timing=envBool(process.env,'MB_TIMING',false);
const topic=process.env.MB_TOPIC,self=process.env.MB_SELF||'mua',peer=process.env.MB_PEER||'miumiu';
let peers;try{peers=peersFromEnv(process.env)}catch(e){console.error('错误：'+e.message);process.exit(1)}
if(!peers.includes(peer))peers.unshift(peer);
const keysDir=keysDirFromEnv();
const ackTimeoutMs=envInt('MB_ACK_TIMEOUT_MS',6000);
const connectTimeoutMs=envInt('MB_CONNECT_TIMEOUT_MS',10000);
const flushBudgetMs=envInt('MB_QUEUE_FLUSH_MS',30000);
const _te=require('./topic').topicError(topic);if(_te){console.error('错误：'+_te);process.exit(1)}
let group=null;
try{group=groupwire.openGroup(process.env,{keysDir,self})}
catch(e){console.error('错误：群模式配置/密钥加载失败：'+e.message);process.exit(1)}
let keys;
if(group)keys={selfX:group.selfX,selfEd:group.selfEd,peer:{}};
else try{keys=loadKeysMulti(keysDir,self,peers)}catch(e){console.error('错误：无法从 '+keysDir+' 加载密钥：'+e.message+'（运行 node client/doctor.js 自检）');process.exit(1)}
// G49③: chunked bounded stdin read (byte cap, never whole-input
// first); empty stdin stays legal (group rotate-only).
const STDIN_MAX_BYTES=512*1024;
const input=(()=>{const chunks=[];let total=0;const buf=Buffer.alloc(65536);
  for(;;){let n;try{n=fs.readSync(0,buf,0,buf.length,null)}catch(e){
    if(e&&e.code==='EAGAIN')continue;throw e}
    if(n===0)break;total+=n;
    if(total>STDIN_MAX_BYTES){console.error('错误：消息太大（上限 512KB）');process.exit(1)}
    chunks.push(Buffer.from(buf.subarray(0,n)))}
  return Buffer.concat(chunks).toString('utf8')})();
// Outbound items in publish order. Pairwise: one message. Group: an
// optional rotation distribution first, then the room message (or
// distribution only for a rotate-only run with empty stdin).
let items;
try{
  if(group){
    const prepared=groupwire.prepareGroupSend(group,input,{save:false});
    items=prepared.distributions.map((text,i)=>({id:prepared.distributionIds[i],from:self,to:'room:'+group.room,text}));
    if(prepared.text!==null)
      items.push({id:prepared.id,from:self,to:'room:'+group.room,text:prepared.text});
    if(prepared.distributions.length)
      console.error('[群模式] 房间 '+group.room+' 轮换到 epoch '+prepared.epoch+'，先分发新群密钥');
  }else{
    const mid=crypto.randomUUID();
    const scope=visibility.normalizeScope(process.env.MB_SCOPE);
    const visState=visibility.loadVisibilityState(
      visibility.visibilityFileFromEnv());
    const ownerVisible=visibility.ownerVisibleFor(visState,peer);
    if(scope==='project-private'&&ownerVisible&&!keys.peers.owner){
      // load owner public key on demand; encryptPrivateMessage
      // fails loud if it is missing (no silent downgrade)
      keys.peers.owner=require('./crypto').loadOwnerPublic(keysDir)||undefined;
    }
    items=[{id:mid,from:self,to:peer,
      text:visibility.encryptPrivateMessage({body:input,scope,peer,
        ownerVisible,keys,self,meta:{id:mid,ts:new Date().toISOString()}})}];
  }
}catch(e){console.error('错误：加密/轮换失败（'+require('./broker').brokerErrLabel(e)+'，检查群密钥/轮换配置或运行 node client/doctor.js 自检）');process.exit(1)}
// G49③: reserve encryption/base64 expansion — no envelope >=1MiB.
for(const item of items)if(Buffer.byteLength(item.text)>=1024*1024){
  console.error('错误：消息太大（加密信封须 <1MiB）');process.exit(1)}
const mainId=items[items.length-1].id;
const currentIds=new Set(items.map(i=>i.id));
// Write-ahead enqueue. If the queue is disabled, full, or broken, fall
// back to a direct one-shot send rather than not sending at all.
let queue=null,queued=false,partial=false;
try{
  queue=openQueue(process.env,keysDir);
  if(queue){enqueueMessages(queue,items);queued=true}
}catch(e){
  // G49②: atomic enqueue lands all or none; but if anything of
  // this batch is already on disk (persist-then-error race), it
  // must NEVER be re-sent direct (duplicate) — flush only and
  // report queued/partial truthfully.
  let landed=[];
  try{landed=queue?queue.list().filter(i=>currentIds.has(i.id)):[]}
  catch{landed=[]}
  if(landed.length){
    queued=true;partial=!landed.some(i=>i.id===mainId);
    console.error('警告：离线队列部分入队（'+landed.length+'/'+items.length+
      ' 已落盘），不直发、只走队列重发（'+require('./broker').brokerErrLabel(e)+'）');
  }else{
    console.error('警告：离线队列不可用（'+require('./broker').brokerErrLabel(e)+'），改为直接发送，失败不入队');
    queue=null;queued=false;
  }
}
// Persist the (possibly rotated) ring only after the distribution is
// queued, so a crash cannot advance the epoch while losing it. In
// direct mode this still happens before publishing.
if(group){try{groupwire.save(group)}catch(e){console.error('警告：保存群密钥状态失败（'+require('./broker').brokerErrLabel(e)+'）')}}
const opts={connectTimeout:8000,reconnectPeriod:1000,keepalive:30};
if(process.env.HTTPS_PROXY){const {HttpsProxyAgent}=require('https-proxy-agent');opts.wsOptions={agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)}}
const client=mqtt.connect(require('./broker').resolveBrokerOrExit(process.env),opts);
let readTracker=null;
const tracker=new AckTracker({keys,self,peer,peers:group?null:peers,onAck:()=>logT('收到 ACK'),
  onRead:(readId,from)=>{
    if(group){
      if(!readTracker)readTracker=new ReadTracker(
        groupwire.approvedMembers(group)||[],{self});
      const s=readTracker.record(from,readId);
      const line=readLogLine(from,readId,{approved:groupwire.approvedMembers(group)||[],count:[s.readCount,s.total]});
      if(line)console.error(line);
    }else{const line=readLogLine(from,readId,{approved:peers});if(line)console.error(line);}
  },
  extraControl:group?(d=>groupwire.groupControl(group,d)):null});
const publish=makePublish(client,topic,ackTimeoutMs);
const waitAck=(ackId,ms,opts)=>tracker.waitAck(ackId,ms,opts);
const ackInfoFor=(id)=>tracker.ackInfoFor(id);
const sentLog=sentLogFor(keysDir);
const onSent=(info)=>sentLog({...info,status:'acked'});
let finished=false,lastError=null;
let unknown=false;
function finish(acked,reason,fatal){
  if(finished)return;finished=true;
  // Ack-semantics batch: queue disappearance never proves delivery.
  // Only flush's sent list (checked by the caller) sets acked; an
  // item gone from queue+deadLetters without that proof is unknown.
  if(!acked&&queued&&queue){
    try{
      const stillQueued=queue.list().some(i=>i.id===mainId);
      const dead=queue.deadLetters().some(i=>i.id===mainId);
      if(!stillQueued&&!dead&&!partial)unknown=true; // partial: main never landed, not vanished
      if(dead)queued=false;
    }catch(e){console.error('警告：核查离线队列状态失败 (queue check, mid='+mainId+')，按 queued 报告（'+require('./broker').brokerErrLabel(e)+'）')}
  }
  try{client.end(true)}catch(e){}
  const status=acked?'acked':unknown?'unknown':queued?(partial?'partial':'queued'):'no-ack';
  console.error('mid='+mainId+' status='+status);
  if(unknown){
    console.error('警告：队列条目消失但未收到 ACK，状态 unknown mid='+mainId);
    sentLog({mid:mainId,to:items[items.length-1].to,ackedBy:null,status:'unknown',ms:Date.now()-t0});
    console.log('unknown');process.exit(4);
  }
  if(acked){console.log('acked');process.exit(0)}
  if(queued){
    if(partial){console.error('未收到 ACK，本批仅部分入离线队列（partial），已落盘部分将自动重发'+(reason?'（'+reason+'）':''));
      console.log('partial');process.exit(4)}
    console.error('未收到 ACK，消息已入离线队列，将自动重发'+(reason?'（'+reason+'）':''));
    console.log('queued');process.exit(4);
  }
  if(reason)console.error('错误：'+reason+'（检查 MB_BROKER/代理，运行 node client/doctor.js 自检）');
  if(fatal)process.exit(1); // pre-v0.2 connection-failure exit code
  console.log('no-ack');process.exit(4);
}
// Safety net only: connect budget + flush budget + one full retry
// round per new item + slack. Normal paths finish far sooner.
const safety=setTimeout(()=>finish(false,'发送超时',true),
  connectTimeoutMs+flushBudgetMs+items.length*4*ackTimeoutMs+10000);
safety.unref&&safety.unref();
client.on('message',(t,m)=>{
  if(m.length>1024*1024)return;
  let d;try{d=JSON.parse(m.toString())}catch(e){return}
  tracker.handle(d); // only encrypted signed inner ACKs count;
  // read receipts are logged/counted, never ACKed, never resolve a send
});
client.on('error',e=>{lastError=e}); // reconnectPeriod retries; connect deadline decides
const connectTimer=setTimeout(()=>finish(false,'连接 broker 超时'+(lastError?'（'+require('./broker').brokerErrLabel(lastError)+'）':''),true),connectTimeoutMs);
client.once('connect',()=>{
  clearTimeout(connectTimer);logT('连接 broker');
  client.subscribe(topic,{qos:1},async err=>{
    if(err)return finish(false,'订阅失败（'+require('./broker').brokerErrLabel(err)+'）',true);
    logT('订阅完成');
    try{
      if(queue&&queued){
        // Older queued items get one attempt per flush round; the new
        // items (distribution + message) keep the full retry count.
        const r=await flushQueue(queue,{publish,waitAck,timeoutMs:ackTimeoutMs,
          budgetMs:flushBudgetMs,onSent,ackInfoFor,roomEpoch:(room)=>{if(!group||group.room!==room)return null;groupwire.refresh(group);return group.ring.currentEpoch},retriesForItem:item=>currentIds.has(item.id)?3:0});
        if(r.dropped.length)console.error('警告：'+r.dropped.length+' 条队列消息已进死信（重试耗尽或内容不合法），见队列文件 deadLetters');
        if(r.sent.includes(mainId))return finish(true);
        if(r.dropped.includes(mainId)){queued=false;return finish(false,'消息已进死信，未送达')}
        return finish(false);
      }
      let acked=true;
      for(const item of items){
        const itemT0=Date.now();
        const kind=item.to.startsWith('room:')?'group':'pairwise';
        const r=await sendWithRetry({id:item.id,text:item.text,from:self,timeoutMs:ackTimeoutMs,publish,waitAck,expectFrom:item.to,kind,ackInfoFor});
        if(!r.acked)acked=false;
        else sentLog({mid:item.id,to:item.to,ackedBy:r.ackedBy,kind,status:'acked',ms:Date.now()-itemT0});
      }
      finish(acked);
    }catch(e){finish(false,require('./broker').brokerErrLabel(e))}
  });
});
