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
// Read receipts (§5.1): after a message is written to the inbox a
// {type:'read',read_id} receipt follows the ACK, unless
// MB_READ_RECEIPTS=0. Inbound receipts are consumed and logged
// (group: 已读人数 via ReadTracker), never ACKed. Distributions,
// ACKs and receipts themselves get no receipt.
// Env: MB_TOPIC (required, private), MB_SELF, MB_PEER, MB_PEERS
// (comma-separated inbound allowlist, default MB_PEER), MB_KEYS_DIR,
// MB_INBOX, MB_BROKER, MB_ACK_TIMEOUT_MS, MB_QUEUE, MB_QUEUE_FILE,
// MB_QUEUE_MAX, MB_QUEUE_MAX_RETRIES, MB_QUEUE_FLUSH_MS, MB_QUEUE_POLL_MS,
// MB_READ_RECEIPTS, MB_ROOM, MB_MEMBERS, MB_GROUP_FILE (group mode)
// Usage: node client/listen.js [timeout-seconds]
// Exit: 0 received (or inbox-quota refusal, no ACK), 1 inbox write
// failure (no ACK), 2 timed out, 3 connection error before first connect.
// Exiting waits for an in-flight queue flush round to settle (bounded
// by the ACK timeout) so a just-ACKed item is removed, not resent.
const mqtt=require('mqtt'),fs=require('fs'),os=require('os'),path=require('path');
const {loadKeysMulti,peersFromEnv,keysForPeer,decryptText,encryptText}=require('./crypto');
const visibility=require('./visibility');
const {validateEnvelope,maxAgeFromEnv,innerMaxAgeFromEnv,requireBindingFromEnv}=require('./envelope');
const {keysDirFromEnv,inboxFromEnv,assertInboxQuota,isInboxQuotaError,makeInboxUsageCache}=require('./paths');
const {Dedup}=require('./reliability');
const {writeExclusiveDurable}=require('./atomic');
const {AckTracker,flushQueue,openQueue,makePublish,nextFlushDelayMs,makeSameErrorLogger,queuePollMsFromEnv}=require('./outbox');
const {readReceiptsEnabled,pairwiseReadText,ReadTracker,readLogLine}=require('./read');
const groupwire=require('./groupwire');
const {DuplicateGate,FailureLogThrottle}=require('./reack');
const crypto=require('crypto');
const {envInt:strictEnvInt,envBool}=require('./env-int');const envInt=(name,d,min=0)=>strictEnvInt(process.env,name,d,{min});
if(process.argv.length>3){console.error('错误：listen.js 多余参数 '+(process.argv.length-3)+' 个。用法: node client/listen.js [timeout-seconds]');process.exit(1)}
const {cliInt}=require('./env-int');const secs=cliInt(process.argv[2]||'240',{min:1,max:86400});if(secs===null){console.error('错误：监听秒数必须是1-86400的整数');process.exit(1)}
const topic=process.env.MB_TOPIC,peer=process.env.MB_PEER||'miumiu';let self=process.env.MB_SELF||'mua';
// Multi-peer pairwise: MB_PEERS allowlist (verify by sender,
// ACK/read back to sender); MB_PEER is the default peer.
let peers;try{peers=peersFromEnv(process.env)}catch(e){console.error('错误：'+e.message);process.exit(1)}
if(!peers.includes(peer))peers.unshift(peer);
const keysDir=keysDirFromEnv();
const inbox=inboxFromEnv();
// Shared 60s usage cache (paths): listen is one-shot so hits are
// rare (a second delivery in the ACK window), but the quota path
// stays identical to the daemon's, stamp check included.
const inboxCache=makeInboxUsageCache(inbox);
const ackTimeoutMs=envInt('MB_ACK_TIMEOUT_MS',6000,1);
const flushBudgetMs=envInt('MB_QUEUE_FLUSH_MS',30000);
const pollMs=queuePollMsFromEnv(process.env);
const _te=require('./topic').topicError(topic);if(_te){console.error('错误：'+_te);process.exit(1)}
let group=null;
try{group=groupwire.openGroup(process.env,{keysDir,self})}
catch(e){console.error('错误：群模式配置/密钥加载失败：'+e.message);process.exit(1)}
if(group)self=group.self; // per-room identity (MB_ROOM_IDENTITIES)
let keys;
if(group)keys={selfX:group.selfX,selfEd:group.selfEd,peer:{}};
else try{keys=loadKeysMulti(keysDir,self,peers)}catch(e){console.error('错误：无法从 '+keysDir+' 加载密钥：'+e.message+'（运行 node client/doctor.js 自检）');process.exit(1)}
let queue=null;
try{
  queue=openQueue(process.env,keysDir);
}catch(e){console.error('警告：离线队列不可用（'+require('./err-label').brokerErrLabel(e)+'），本次监听不重发队列消息');queue=null}
function ackPayload(d){const id=crypto.randomUUID(),ts=new Date().toISOString();
  const inner=JSON.stringify({from:self,type:'ack',ack_id:d.id,ts});
  return JSON.stringify({from:self,id,ts,text:encryptText(inner,keysForPeer(keys,d.from),self,d.from,{id,ts})})}
function groupAckPayload(d){const id=crypto.randomUUID();
  const text=groupwire.groupAckText(group,d,id);if(!text)return null;
  return JSON.stringify({from:self,id,ts:new Date().toISOString(),text})}
const readEnabled=readReceiptsEnabled(process.env);
function readPayload(d){const id=crypto.randomUUID(),ts=new Date().toISOString();
  return JSON.stringify({from:self,id,ts,
    text:pairwiseReadText({keys:keysForPeer(keys,d.from),self,peer:d.from,readId:d.id,id,ts})})}
function groupReadPayload(d){const id=crypto.randomUUID();
  const text=groupwire.groupReadText(group,d,id);if(!text)return null;
  return JSON.stringify({from:self,id,ts:new Date().toISOString(),text})}
// Group read count for receipts seen while listening (per message id).
let readTracker=null;
function onReadReceipt(readId,from){
  if(group){
    if(!readTracker)readTracker=new ReadTracker(
      groupwire.approvedMembers(group)||[],{self});
    const s=readTracker.record(from,readId);
    const line=readLogLine(from,readId,{approved:groupwire.approvedMembers(group)||[],count:[s.readCount,s.total]});
    if(line)console.error(line);
  }else{const line=readLogLine(from,readId,{approved:peers});if(line)console.error(line);}
}
// Persisted dedup (MB_DEDUP_FILE, MB_DEDUP=0 disables): a restarted
// listener must still suppress replays of already-delivered ids.
const dedup=new Dedup(50000,!envBool(process.env,'MB_DEDUP',true)?{}:
  {file:process.env.MB_DEDUP_FILE||path.join(path.dirname(keysDir),'dedup.json')});
// Batch E2 mirror of daemon: duplicate rate limit + group digest
// gate + inbound failure-log throttle (client/reack.js).
const dupGate=new DuplicateGate();
// S5 mirror of daemon: inbound token buckets before verify/decrypt.
const inboundLimit=require('./inbound-limit');
const inboundLimiter=new inboundLimit.InboundLimiter(inboundLimit.configFromEnv(process.env));
const failLog=new FailureLogThrottle();
const fail=(site,what,e)=>{const label=require('./err-label').brokerErrLabel(e);
  failLog.report(site+'|'+what+'|'+label,what+'（'+label+'）')};
const opts={connectTimeout:8000,reconnectPeriod:1000,keepalive:30};
if(process.env.HTTPS_PROXY){const {HttpsProxyAgent}=require('https-proxy-agent');opts.wsOptions={agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)}}
const client=mqtt.connect(require('./broker').resolveBrokerOrExit(process.env),opts);
const tracker=new AckTracker({keys,self,peer,peers:group?null:peers,onRead:onReadReceipt,
  extraControl:group?(d=>groupwire.groupControl(group,d)):null});
const publish=makePublish(client,topic,ackTimeoutMs);
const sentLog=require('./sent-log').makeSentLogger(process.env,keysDir);
let connected=false,subscribed=false,everSubscribed=false,terminal=false,stopping=false,flushing=null,flushAgain=false,flushTimer=null,exited=false;
function exitOnce(code){
  if(exited)return;exited=true;stopping=true;terminal=true;
  if(flushTimer)clearTimeout(flushTimer);
  if(pollTimer)clearInterval(pollTimer);
  let doneFired=false;
  const done=()=>{if(doneFired)return;doneFired=true;
    try{client.end(true)}catch(e){}process.exit(code)};
  // G49①: let an in-flight flush settle, but bounded grace — a
  // stuck flushing promise must not hang exit forever.
  if(flushing){flushing.then(done,done);
    setTimeout(done,ackTimeoutMs+5000).unref?.();}
  else done();
}
const timer=setTimeout(()=>exitOnce(2),secs*1000);
function scheduleFlush(){
  if(!queue||stopping||!subscribed)return;
  if(flushTimer)clearTimeout(flushTimer);
  let delay=null;
  try{delay=nextFlushDelayMs(queue)}catch(e){console.error('警告：读取离线队列失败（'+require('./err-label').brokerErrLabel(e)+'）')}
  if(delay===null)return;
  // A missing room context or failed ring save can leave a due head
  // unattempted. Avoid a zero-delay retry loop until it can recover.
  flushTimer=setTimeout(()=>runFlush(),Math.max(250,Math.min(delay,65000)));
  flushTimer.unref&&flushTimer.unref();
}
function runFlush(){
  if(!queue||stopping||!subscribed)return Promise.resolve();
  if(flushing){flushAgain=true;return flushing}
  flushing=(async()=>{
    try{
      do{
        flushAgain=false;
        const r=await flushQueue(queue,{publish,waitAck:(id,ms,opts)=>tracker.waitAck(id,ms,opts),roomEpoch:(room)=>{if(!group||group.room!==room)return null;groupwire.refresh(group);return group.ring.currentEpoch},
          ensureDistribution:(room,item)=>groupwire.ensureDistribution(group,item,queue),
          timeoutMs:ackTimeoutMs,budgetMs:flushBudgetMs,shouldStop:()=>stopping,
          onSent:(info)=>sentLog({...info,status:'acked'}),
          ackInfoFor:(id)=>tracker.ackInfoFor(id)});
        if(r.sent.length)console.error('[离线队列] 已重发并收到 ACK '+r.sent.length+' 条，剩余 '+r.remaining+' 条');
        if(r.dropped.length)console.error('[离线队列] '+r.dropped.length+' 条已进死信（重试耗尽或内容不合法），剩余 '+r.remaining+' 条');
      }while(flushAgain&&!stopping);
    }catch(e){console.error('警告：离线队列重发失败（'+require('./err-label').brokerErrLabel(e)+'）')}
    finally{flushing=null;scheduleFlush()}
  })();
  return flushing;
}
// Pick up items queued by a concurrent send.js while we listen.
// Same poll error logs once only (again when the message changes).
const pollErrorLog=makeSameErrorLogger('警告：轮询离线队列失败 (queue poll)：');
const pollTimer=(queue&&pollMs>0)?setInterval(()=>{
  if(stopping||!subscribed||flushing)return;
  try{if(nextFlushDelayMs(queue)===0)runFlush();pollErrorLog.reset()}
  catch(e){pollErrorLog(e)}
},pollMs):null;
if(pollTimer)pollTimer.unref&&pollTimer.unref();
client.on('connect',()=>{
  connected=true;
  // G49⑤: connected != subscribed; flush/poll only on subscribed.
  // Subscribe failure: bounded retry, then exit 3 (never sit
  // connected-but-unsubscribed flushing into the void).
  let attempts=0;
  const trySubscribe=()=>{
    client.subscribe(topic,{qos:1},err=>{
      if(err){
        if(++attempts<3){setTimeout(trySubscribe,1000).unref?.();return}
        console.error('错误：订阅失败（'+require('./err-label').brokerErrLabel(err)+'）');
        exitOnce(3);return;
      }
      subscribed=true;everSubscribed=true;
      runFlush(); // initial connect and every reconnect: recovery point
    });
  };
  trySubscribe();
});
client.on('close',()=>{connected=false;subscribed=false});
client.on('message',(t,m)=>{
  if(m.length>1024*1024)return; // oversized: drop, no ACK
  let d; try{d=JSON.parse(m.toString())}catch(e){return}
  if(d&&d.from===self)return; // our own publish echoed back by the broker
  // Envelope sanity + replay window first (cheap), then decrypt/verify
  // before dedup/ACK: an invalid, stale or plaintext message must not
  // consume the id or be ACKed, so a valid retry is still delivered.
  // Group mode accepts any approved member, pairwise only MB_PEER
  // (groupwire additionally checks the approved-member list).
  // S5: rate limit before validation/verify/decrypt; only
  // approved names key a per-sender bucket (group: approved
  // members, pairwise: peers). Over-limit: silent drop.
  const _approved=group?(groupwire.approvedMembers(group)||[]):peers;
  if(!inboundLimiter.allow(d&&_approved.includes(d.from)?d.from:null))return;
  // Group: anySender opt-out -- groupwire decides (approved list,
  // owner-signed bootstrap init, removed-member ACK); pairwise
  // passes the approved peers list and fails closed without it.
  const bad=validateEnvelope(d,group?{anySender:true,maxAgeMs:maxAgeFromEnv()}:{peers,maxAgeMs:maxAgeFromEnv()});
  if(bad){failLog.report('listen-envelope|'+bad,'丢弃不合法信封：'+bad);return}
  if(tracker.handle(d))return; // encrypted ACK/read receipt: consumed, never ACKed
  // G49①: terminal latch — after deliver/exit begins, only ACK/read
  // consumption above may proceed; no further deliver/distribution.
  if(terminal)return;
  if(group)return handleGroup(d);
  let plain; try{plain=visibility.decryptPrivateMessage(d.text,{keys,self,from:d.from,
    meta:{id:d.id,requireBinding:requireBindingFromEnv(),maxAgeMs:innerMaxAgeFromEnv()}})}
  catch(e){fail('listen-pairwise','解密/验签失败，不回 ACK',e);return}
  try{const inner=JSON.parse(plain);
    if(inner&&(inner.type==='ack'||inner.type==='read'))return;
    if(inner&&inner.type==='visibility-change'){
      if(dedup.has(d.id)){console.error('[listen] 重复 visibility-change mid='+d.id+' from='+d.from+'，re-ACK 不重复应用');let pl=null;try{pl=ackPayload(d)}catch(e){fail('listen-pairwise','警告：发送 ACK 失败（visibility duplicate）',e)}if(pl&&dupGate.allow('ack',d.id,d.from,peers))client.publish(topic,pl,{qos:1});failLog.reset('listen-pairwise|');return}
      const ev=visibility.parseVisibilityChange(inner);
      const file=visibility.visibilityFileFromEnv();
      const state=visibility.loadVisibilityState(file,{strict:true});
      if(visibility.applyVisibilityChange(state,d.from,ev)==='stale'){
        dedup.check(d.id,{from:d.from,kind:'visibility-change'});client.publish(topic,ackPayload(d),{qos:1});
        return;
      }
      visibility.saveVisibilityState(file,state);
      try{require('./audit').createAuditLog({}).record(
        {type:'visibility-change',actor:d.from,scope:ev.scope,
         ownerVisible:ev.ownerVisible,mid:d.id})}
      catch(e){console.error('警告：visibility-change 审计记录失败 (audit, actor='+
        d.from+' scope='+ev.scope+' mid='+d.id+')（'+require('./err-label').brokerErrLabel(e)+'）')}
      dedup.check(d.id,{from:d.from,kind:'visibility-change'});client.publish(topic,ackPayload(d),{qos:1});
      return;
    }
    if(inner&&inner.type==='msg'){
      // G49④: non-string body dropped, keep listening; no dedup
      // record, no ACK (never reaches deliver as a write failure).
      if(typeof inner.body!=='string'){
        failLog.report('listen-body','丢弃内层 body 非字符串消息，不回 ACK');return}
      plain=inner.body;
    }
  }catch(e){let isVis=false;try{isVis=JSON.parse(plain).type==='visibility-change'}catch{}if(isVis){fail('listen-pairwise','visibility-change 处理失败，不落 inbox 不回 ACK',e);return}}
  if(dedup.has(d.id)){
    // Verified above (decrypt first): rate-limit the reply only.
    // Ack-semantics batch mirror of daemon: re-ACK only recorded
    // kind=msg, log mid/from, warn on missing recorded inbox file;
    // legacy meta-less rows still re-ACK.
    const dupMeta=dedup.meta(d.id);
    if(dupMeta&&dupMeta.kind&&dupMeta.kind!=='msg'){
      console.error('[listen] 重复非 msg 条目不 re-ACK mid='+d.id+' from='+d.from+' kind='+dupMeta.kind);
      return;
    }
    if(dupMeta&&dupMeta.inboxName&&!fs.existsSync(path.join(inbox,path.basename(dupMeta.inboxName))))
      console.error('警告：重复消息的 inbox 文件缺失 mid='+d.id+' from='+d.from+' inbox='+dupMeta.inboxName+'（可能已被消费删除；仍 re-ACK）');
    console.error('[listen] 重复消息 re-ACK mid='+d.id+' from='+d.from+(dupMeta&&dupMeta.inboxName?' inbox='+dupMeta.inboxName:' inbox=-'));
    let ackP=null,readP=null;
    try{ackP=ackPayload(d)}catch(e){fail('listen-pairwise','警告：发送 ACK 失败（duplicate）',e)}
    if(ackP&&dupGate.allow('ack',d.id,d.from,peers))client.publish(topic,ackP,{qos:1});
    if(readEnabled){try{readP=readPayload(d)}catch(e){fail('listen-pairwise','警告：发送已读回执失败（duplicate）',e)}
      if(readP&&dupGate.allow('read',d.id,d.from,peers))try{client.publish(topic,readP,{qos:1})}catch(e){fail('listen-pairwise','警告：发送已读回执失败（duplicate）',e)}}
    failLog.reset('listen-pairwise|');
    return;
  }
  // Dedup recorded inside deliver after the inbox write succeeds:
  // recording first would ACK away a crash/write failure as a dup.
  deliver(d.from,plain,()=>ackPayload(d),readEnabled?()=>readPayload(d):null,
    (inboxName)=>{dedup.check(d.id,{from:d.from,kind:'msg',inboxName});dupGate.record(d.id,d.from,d.text,{acked:true,read:readEnabled});failLog.reset('listen-pairwise|')},d.id);
});
function deliver(from,plain,makeAck,makeRead,onWritten,mid){
  terminal=true; // G49① latch (idempotent)
  stopping=true; // flush finishes its current round, starts no new item
  clearTimeout(timer);
  const ts=new Date().toISOString().replace(/[-:T]/g,'').slice(0,14);
  const name=group?`${from}-group-${group.room}-${ts}-${crypto.randomBytes(3).toString('hex')}.txt`
    :`${from}-realtime-${ts}-${crypto.randomBytes(3).toString('hex')}.txt`;
  // Inbox quota (batch 4a) + error split (batch 4b): only
  // INBOX_QUOTA is quota refusal (exit 0, contract unchanged); any
  // real fs error is a write failure with its label and exit 1, so
  // callers do not mistake it for "received". Neither ACKs nor
  // records dedup, so the sender retries.
  try{
    fs.mkdirSync(inbox,{recursive:true,mode:0o700});
    assertInboxQuota(inbox,Buffer.byteLength(plain)+1,process.env,inboxCache.usage());
    // fsync before ACK (see daemon writeInbox): ACKed must survive crash.
    const stampBefore=inboxCache.stamp(); // G60① tight pre-write proof
    writeExclusiveDurable(path.join(inbox,name),plain+'\n',0o600);
    inboxCache.noteWrite(Buffer.byteLength(plain)+1,stampBefore);
  }catch(e){
    if(isInboxQuotaError(e)){console.error('inbox 配额已满，拒收不回 ACK（'+require('./err-label').brokerErrLabel(e)+'）');exitOnce(0)}
    else{console.error('写 inbox 失败，不回 ACK（'+require('./err-label').brokerErrLabel(e)+'）');exitOnce(1)}
    return;
  }
  if(onWritten)onWritten(name);
  // Metadata only: mid + filename reconcile with sender sent.jsonl.
  console.error('[listen] 收到消息 '+name+' mid='+(mid||'-')+' from='+from);
  console.log(name);
  // ACK first, then the read receipt (§5.1) when enabled; exit after
  // both publish callbacks (bounded by the 5 s safety timer).
  let pending=makeRead?2:1,settled=false;
  const proceed=()=>{if(--pending<=0&&!settled){settled=true;exitOnce(0)}};
  setTimeout(()=>{if(!settled){settled=true;exitOnce(0)}},5000);
  const ackP=makeAck();if(ackP)client.publish(topic,ackP,{qos:1},proceed);else proceed();
  if(makeRead){
    // A receipt failure must not fail an already-delivered message.
    try{const rp=makeRead();if(rp)client.publish(topic,rp,{qos:1},proceed);else proceed()}
    catch(e){console.error('警告：发送已读回执失败（'+require('./err-label').brokerErrLabel(e)+'）');proceed()}
  }
}
function replyGroupDuplicate(d,entry){
  groupwire.refresh(group); // stamp-cached; leaver drops out
  const approved=groupwire.approvedMembers(group)||[];
  // Construct before consuming the rate slot; ack/read independent.
  if(entry.acked){
    let payload=null;
    try{payload=groupAckPayload(d)}catch(e){fail('listen-group','警告：发送群 ACK 失败（duplicate）',e)}
    if(payload&&dupGate.allow('ack',d.id,d.from,approved))
      try{client.publish(topic,payload,{qos:1})}catch(e){fail('listen-group','警告：发送群 ACK 失败（duplicate）',e)}
  }
  if(entry.read&&readEnabled){
    let payload=null;
    try{payload=groupReadPayload(d)}catch(e){fail('listen-group','警告：发送已读回执失败（duplicate）',e)}
    if(payload&&dupGate.allow('read',d.id,d.from,approved))
      try{client.publish(topic,payload,{qos:1})}catch(e){fail('listen-group','警告：发送已读回执失败（duplicate）',e)}
  }
}
function handleGroup(d){
  // Duplicate envelope (retry after a lost ACK): re-ACK, never
  // re-deliver or re-apply. Fast path only on an exact
  // (id, from, digest) hit for a delivered message; a miss
  // (forged/unknown/restart) verifies first and only a verified
  // duplicate is replied to -- forged gets zero publish.
  // group-key duplicates always re-verify (stale path persists).
  const wasDuplicate=dedup.has(d.id);
  if(wasDuplicate){
    const entry=dupGate.lookup(d.id,d.from,d.text);
    if(entry&&entry.kind==='msg'){replyGroupDuplicate(d,entry);failLog.reset('listen-group|');return}
  }
  let r;
  try{r=groupwire.handleGroupEnvelope(group,d,{audit:(entry)=>{
    try{require('./audit').createAuditLog({}).record(entry)}
    catch(e){console.error('警告：owner-resync 审计记录失败 (audit, result='+
      entry.result+' room='+(entry.room||'-')+')（'+
      require('./err-label').brokerErrLabel(e)+'）')}}})}
  catch(e){fail('listen-group','群消息处理失败，不回 ACK',e);return}
  // Owner resync (§8.1): publish the signed current-epoch response
  // once and keep listening; another member's response is the
  // owner's, ignored whole. Neither is delivered or ACKed.
  if(r.kind==='owner-resync-resp'){
    client.publish(topic,JSON.stringify({from:r.from,
      id:crypto.randomUUID(),ts:new Date().toISOString(),
      text:r.text}),{qos:1});
    console.error('[owner-resync] 房间 '+r.room+
      ' 已响应 owner 请求，当前 epoch '+r.epoch+'（只发当前 epoch，不轮换）');
    failLog.reset('listen-group|');return;
  }
  if(r.kind==='owner-resync-resp-ignored')return;
  if(r.kind==='ack'||r.kind==='read'){
    // tracker normally consumes these first; never ACK either.
    if(r.kind==='read')onReadReceipt(r.read_id,r.from);
    return;
  }
  if(r.kind==='group-closed'||r.kind==='group-removed'){
    // Verified owner-signed leave: ring tombstoned+persisted by
    // groupwire. ACK under the old epoch key when built; a verified
    // duplicate retry has no ackText (old key cleared), just log.
    console.error('[群模式] 房间 '+group.room+(r.kind==='group-closed'
      ?' 已被 owner 关闭（epoch '+r.epoch+'），本端已自动退房并清除群密钥。请从配置中删除该房间（MB_ROOMS/MB_ROOM）后重启。'
      :' 你已被 owner 移出（epoch '+r.epoch+'），本端已自动退房并清除群密钥。请从配置中删除该房间（MB_ROOMS/MB_ROOM）后重启。'));
    dedup.check(d.id,{from:d.from,kind:r.kind});
    dupGate.record(d.id,d.from,d.text,{acked:true,kind:r.kind});
    if(r.ackText&&r.ackId)
      client.publish(topic,JSON.stringify({from:group.self,id:r.ackId,
        ts:new Date().toISOString(),text:r.ackText}),{qos:1});
    failLog.reset('listen-group|');
    return;
  }
  if(r.kind==='group-key'||r.kind==='group-key-stale'){
    if(wasDuplicate&&r.kind==='group-key-stale'){
      dupGate.record(d.id,d.from,d.text,{acked:true,kind:'group-key'});
      replyGroupDuplicate(d,{acked:true,read:false});
      failLog.reset('listen-group|');
      return;
    }
    // Distribution applied+persisted (or already held): ACK so the
    // rotator's queue drops it, then keep listening for a message.
    console.error('[群模式] 房间 '+group.room+' '+(r.kind==='group-key'
      ?'已应用 epoch '+r.epoch+' 群密钥（'+r.reason+'，成员 '+r.members.join(',')+'）'
      :'已持有 epoch '+r.epoch+' 群密钥，重复分发'));
    dedup.check(d.id,{from:d.from,kind:'group-key'});
    dupGate.record(d.id,d.from,d.text,{acked:true,kind:'group-key'});
    const gap=groupAckPayload(d);if(gap)client.publish(topic,gap,{qos:1});
    failLog.reset('listen-group|');
    return;
  }
  if(wasDuplicate){
    const entry={acked:true,read:false}; // backfill ack only
    dupGate.record(d.id,d.from,d.text,entry);
    replyGroupDuplicate(d,entry);
    failLog.reset('listen-group|');
    return;
  }
  deliver(r.from,r.plain,()=>groupAckPayload(d),
    readEnabled?()=>groupReadPayload(d):null,
    (inboxName)=>{dedup.check(d.id,{from:d.from,kind:'msg',inboxName});dupGate.record(d.id,d.from,d.text,{acked:true,read:readEnabled});failLog.reset('listen-group|')},d.id);
}
client.on('error',e=>{
  if(!everSubscribed){console.error('错误：连接 broker 失败（'+require('./err-label').brokerErrLabel(e)+'，检查 MB_BROKER/代理，运行 node client/doctor.js 自检）');process.exit(3)}
  console.error('警告：broker 连接错误，等待重连后继续重发队列（'+require('./err-label').brokerErrLabel(e)+'）');
});
