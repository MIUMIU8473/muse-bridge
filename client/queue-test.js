// Tests for client/queue.js. Run: node client/queue-test.js
// Uses only a temp directory; no network, no real queue file.
const assert=require('assert'),fs=require('fs'),os=require('os'),path=require('path');
const {OfflineQueue}=require('./queue');
let passed=0;
function ok(name){ passed+=1; console.log('ok - '+name); }
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'muse-bridge-queue-test-'));
try{
  const file=path.join(dir,'queue.json');

  // FIFO order, peek, idempotent enqueue by id.
  let q=new OfflineQueue(file);
  assert.strictEqual(q.size,0);
  assert.strictEqual(q.peek(),null);
  assert.strictEqual(q.dequeue(),null);
  const a=q.enqueue({text:'cipher-a'},{id:'m1'});
  q.enqueue({text:'cipher-b'},{id:'m2'});
  assert.strictEqual(a.attempts,0);
  assert.strictEqual(q.enqueue({text:'cipher-a-again'},{id:'m1'}).payload.text,'cipher-a');
  assert.strictEqual(q.size,2);
  assert.strictEqual(q.peek().id,'m1');
  assert.deepStrictEqual(q.list().map(i=>i.id),['m1','m2']);
  ok('enqueue/peek FIFO, duplicate id is a no-op');

  // Returned/stored payloads are copies, not live references.
  const payload={text:'cipher-c'};
  q.enqueue(payload,{id:'m3'});
  payload.text='mutated';
  q.peek().payload.text='mutated';
  assert.strictEqual(q.list()[2].payload.text,'cipher-c');
  assert.strictEqual(q.peek().payload.text,'cipher-a');
  q.dequeue('m3');
  ok('payload copy isolation');

  // Retry counter persists across a simulated process restart.
  let r=q.recordFailure('m1');
  assert.strictEqual(r.dropped,false);
  assert.strictEqual(r.item.attempts,1);
  assert.ok(r.item.nextRetryAt>r.item.lastAttemptAt);
  q=new OfflineQueue(file);
  assert.strictEqual(q.size,2);
  assert.strictEqual(q.peek().id,'m1');
  assert.strictEqual(q.peek().attempts,1);
  ok('restart recovery: items, order and retry count restored');

  // Dequeue head, ack by id, unknown id is null.
  assert.strictEqual(q.dequeue().id,'m1');
  assert.strictEqual(q.ack('m2').id,'m2');
  assert.strictEqual(q.ack('missing'),null);
  assert.strictEqual(q.size,0);
  q=new OfflineQueue(file);
  assert.strictEqual(q.size,0);
  ok('dequeue/ack remove items durably');

  // Size cap: enqueue beyond max throws QUEUE_FULL, freeing a slot helps.
  const capped=new OfflineQueue(path.join(dir,'capped.json'),{max:2});
  capped.enqueue('x'); capped.enqueue('y');
  assert.throws(()=>capped.enqueue('z'),e=>e.code==='QUEUE_FULL');
  capped.dequeue();
  capped.enqueue('z');
  assert.strictEqual(capped.size,2);
  ok('queue size cap enforced with QUEUE_FULL');

  // Byte cap mirrors the count cap: refuse whole with QUEUE_FULL and
  // zero mutation (a same-id dead letter is not revived/cleared by a
  // refused enqueue); freeing bytes helps; UTF-8 bytes, not chars.
  {
    const bf=path.join(dir,'bytes.json');
    const probe=new OfflineQueue(path.join(dir,'probe.json'));
    const one=probe.enqueue('桃'.repeat(100),{id:'b1'});
    const oneBytes=Buffer.byteLength(JSON.stringify(one));
    const bq=new OfflineQueue(bf,{maxBytes:oneBytes*2});
    bq.enqueue('桃'.repeat(100),{id:'b1'});
    bq.enqueue('桃'.repeat(100),{id:'b2'});
    assert.throws(()=>bq.enqueue('x',{id:'b3'}),e=>e.code==='QUEUE_FULL');
    assert.strictEqual(bq.size,2);
    // Duplicate id at byte-full still returns the existing item.
    assert.strictEqual(bq.enqueue('桃'.repeat(100),{id:'b1'}).id,'b1');
    bq.dequeue();
    bq.enqueue('x',{id:'b3'});
    assert.strictEqual(bq.size,2);
    // A single item larger than maxBytes is refused even when empty.
    const tiny=new OfflineQueue(path.join(dir,'tiny.json'),{maxBytes:10});
    assert.throws(()=>tiny.enqueue('x'),e=>e.code==='QUEUE_FULL');
    assert.strictEqual(tiny.size,0);
    // Dead letters trim by bytes too, keeping the newest.
    const dq=new OfflineQueue(path.join(dir,'deadbytes.json'),
      {maxBytes:oneBytes,maxRetries:1});
    dq.enqueue('桃'.repeat(100),{id:'d1'});
    dq.recordFailure('d1');
    dq.enqueue('桃'.repeat(100),{id:'d2'});
    dq.recordFailure('d2');
    assert.deepEqual(dq.deadLetters().map(i=>i.id),['d2']);
  }
  ok('queue byte cap QUEUE_FULL zero-mutation, dead trim by bytes');

  // Exhausting retries moves the item to persisted dead letters;
  // re-enqueueing the same id revives it with a fresh counter.
  const retryFile=path.join(dir,'retry.json');
  let rq=new OfflineQueue(retryFile,{maxRetries:2});
  rq.enqueue({text:'cipher-d'},{id:'d1'});
  assert.strictEqual(rq.recordFailure('d1').dropped,false);
  r=rq.recordFailure('d1');
  assert.strictEqual(r.dropped,true);
  assert.strictEqual(r.item.attempts,2);
  assert.strictEqual(rq.size,0);
  assert.strictEqual(rq.recordFailure('d1'),null);
  rq=new OfflineQueue(retryFile,{maxRetries:2});
  assert.deepStrictEqual(rq.deadLetters().map(i=>i.id),['d1']);
  assert.strictEqual(rq.enqueue({text:'cipher-d'},{id:'d1'}).attempts,0);
  assert.strictEqual(rq.deadLetters().length,0);
  assert.strictEqual(rq.size,1);
  ok('retry limit moves item to dead letters; re-enqueue revives');

  // A corrupt queue file is quarantined, not silently discarded,
  // and the queue keeps working afterwards. The quarantine itself
  // logs once at the site (original + quarantine path, no payload),
  // so daemon openQueue -- which has no corruptBackup check -- is
  // not blind; send/listen no longer repeat the warning.
  const corruptFile=path.join(dir,'corrupt.json');
  fs.writeFileSync(corruptFile,'not json{');
  const corruptLogs=[];
  const cq=new OfflineQueue(corruptFile,{log:m=>corruptLogs.push(m)});
  assert.strictEqual(cq.size,0);
  assert.ok(cq.corruptBackup&&fs.existsSync(cq.corruptBackup));
  assert.strictEqual(fs.readFileSync(cq.corruptBackup,'utf8'),'not json{');
  assert.strictEqual(corruptLogs.length,1);
  assert.ok(corruptLogs[0].includes(corruptFile));
  assert.ok(corruptLogs[0].includes(cq.corruptBackup));
  assert.ok(!corruptLogs[0].includes('not json'));
  cq.enqueue({text:'cipher-e'},{id:'e1'});
  assert.strictEqual(new OfflineQueue(corruptFile).peek().id,'e1');
  assert.strictEqual(corruptLogs.length,1);
  ok('corrupt file quarantined, logged once with paths, queue recovers');

  // Non-JSON payloads are rejected instead of being stored as null.
  assert.throws(()=>cq.enqueue(undefined),TypeError);
  assert.throws(()=>cq.enqueue(()=>{}),TypeError);
  ok('non-JSON-serializable payload rejected');

  // drop() dead-letters immediately without burning retries.
  const dropFile=path.join(dir,'drop.json');
  const dq=new OfflineQueue(dropFile);
  dq.enqueue({text:'cipher-f'},{id:'f1'});
  dq.enqueue({text:'cipher-g'},{id:'g1'});
  assert.strictEqual(dq.drop('f1').id,'f1');
  assert.strictEqual(dq.drop('missing'),null);
  assert.deepStrictEqual(dq.list().map(i=>i.id),['g1']);
  assert.deepStrictEqual(new OfflineQueue(dropFile).deadLetters().map(i=>i.id),['f1']);
  ok('drop moves item to dead letters immediately');

  // Two instances (send + listen processes) sharing one file see each
  // other's updates and never resurrect acked items by overwriting.
  const sharedFile=path.join(dir,'shared.json');
  const q1=new OfflineQueue(sharedFile), q2=new OfflineQueue(sharedFile);
  q1.enqueue({text:'cipher-h'},{id:'h1'});
  assert.strictEqual(q2.peek().id,'h1');
  assert.strictEqual(q2.ack('h1').id,'h1');
  assert.strictEqual(q1.size,0);
  q1.enqueue({text:'cipher-i'},{id:'i1'});
  assert.deepStrictEqual(q2.list().map(i=>i.id),['i1']);
  q2.recordFailure('i1');
  assert.strictEqual(q1.peek().attempts,1);
  ok('shared file: instances see updates, no resurrection');

  // A stale lock from a killed process is broken; a fresh lock times out.
  const lockFile=path.join(dir,'locked.json');
  fs.writeFileSync(lockFile+'.lock','999999');
  const old=new Date(Date.now()-60000);
  fs.utimesSync(lockFile+'.lock',old,old);
  const lq=new OfflineQueue(lockFile);
  lq.enqueue({text:'cipher-j'},{id:'j1'});
  assert.strictEqual(lq.size,1);
  fs.writeFileSync(lockFile+'.lock','999999');
  assert.throws(()=>new OfflineQueue(lockFile,{lockTimeoutMs:100}),
    e=>e.code==='QUEUE_LOCK_TIMEOUT');
  fs.unlinkSync(lockFile+'.lock');
  assert.strictEqual(new OfflineQueue(lockFile).size,1);
  ok('stale lock broken, fresh lock times out');

  // chmod failure before rename: logged with context, no throw,
  // item still lands.
  const chmodFile=path.join(dir,'queue-chmod.json');
  const lines=[];
  const chmodQ=new OfflineQueue(chmodFile,{log:(s)=>lines.push(String(s))});
  const realChmod=fs.chmodSync;
  fs.chmodSync=()=>{throw Object.assign(
    new Error('operation not permitted'),{code:'EPERM'});};
  try{ chmodQ.enqueue({text:'cipher-k'},{id:'k1'}); }
  finally{ fs.chmodSync=realChmod; }
  assert.strictEqual(lines.length,1);
  assert.match(lines[0],/离线队列文件 chmod 0600 失败/);
  assert.ok(lines[0].includes(chmodFile),lines[0]);
  assert.ok(!lines[0].includes('cipher-k'),lines[0]);
  assert.strictEqual(chmodQ.size,1);
  ok('chmod failure logs with context, enqueue still lands');

  // New queue directory is created 0700 (existing dirs untouched).
  const nestedFile=path.join(dir,'nested','queue.json');
  const nestedQ=new OfflineQueue(nestedFile);
  nestedQ.enqueue({text:'cipher-nested'},{id:'mn'});
  assert.strictEqual(fs.statSync(path.dirname(nestedFile)).mode&0o777,0o700);
  ok('new queue directory created 0700');

  // Rename failure: tmp removed, old queue file untouched, throws.
  const renameFile=path.join(dir,'queue-rename.json');
  const renameQ=new OfflineQueue(renameFile);
  renameQ.enqueue({text:'cipher-r1'},{id:'r1'});
  const before=fs.readFileSync(renameFile,'utf8');
  const realRename=fs.renameSync;
  fs.renameSync=()=>{throw Object.assign(
    new Error('simulated rename failure'),{code:'EIO'});};
  try{ assert.throws(()=>renameQ.enqueue({text:'cipher-r2'},{id:'r2'}),
    /simulated rename failure/); }
  finally{ fs.renameSync=realRename; }
  assert.strictEqual(fs.readFileSync(renameFile,'utf8'),before);
  assert.deepStrictEqual(fs.readdirSync(dir)
    .filter(f=>f.startsWith('queue-rename.json.tmp-')),[]);
  ok('rename failure removes tmp, old queue untouched');

  // Lock pid write failure: lock cleaned, not left pid-less.
  const lockWriteFile=path.join(dir,'queue-lock-write.json');
  const realWriteSync=fs.writeSync;
  fs.writeSync=()=>{throw Object.assign(
    new Error('simulated lock write failure'),{code:'EIO'});};
  try{ assert.throws(()=>new OfflineQueue(lockWriteFile),
    /simulated lock write failure/); }
  finally{ fs.writeSync=realWriteSync; }
  assert.strictEqual(fs.existsSync(lockWriteFile+'.lock'),false);
  assert.strictEqual(new OfflineQueue(lockWriteFile).size,0);
  ok('lock pid write failure cleans lock, retry opens');

  // Lock unlink failure: finally/stale/write-cleanup warn path+code,
  // ENOENT silent; stale keeps throwing, finally never throws.
  const unlinkFile=path.join(dir,'queue-unlink.json');
  const ulines=[];
  const uq=new OfflineQueue(unlinkFile,{log:(s)=>ulines.push(String(s))});
  const realUnlink=fs.unlinkSync;
  try{
    fs.unlinkSync=()=>{throw Object.assign(
      new Error('operation not permitted'),{code:'EPERM'});};
    uq.enqueue({text:'cipher-u1'},{id:'u1'}); // finally unlink fails
    assert.strictEqual(uq.size,1);
    assert.strictEqual(ulines.length,1);
    assert.ok(ulines[0].includes(unlinkFile+'.lock')&&
      ulines[0].includes('EPERM'),ulines[0]);
    assert.ok(!ulines[0].includes('cipher-u1'),ulines[0]);
    realUnlink(unlinkFile+'.lock');
    fs.unlinkSync=()=>{throw Object.assign(
      new Error('no such file'),{code:'ENOENT'});};
    uq.enqueue({text:'cipher-u2'},{id:'u2'});
    assert.strictEqual(ulines.length,1); // ENOENT silent
    realUnlink(unlinkFile+'.lock');
    // Stale reclaim unlink EPERM: warn once, still throws (no spin).
    fs.writeFileSync(unlinkFile+'.lock','999999');
    const uold=new Date(Date.now()-60000);
    fs.utimesSync(unlinkFile+'.lock',uold,uold);
    fs.unlinkSync=()=>{throw Object.assign(
      new Error('operation not permitted'),{code:'EPERM'});};
    assert.throws(()=>uq.enqueue({text:'cipher-u3'},{id:'u3'}),
      e=>e.code==='EPERM');
    assert.strictEqual(ulines.length,2);
    realUnlink(unlinkFile+'.lock');
    // Write-failure cleanup unlink EPERM: warn, write error throws.
    const realWrite2=fs.writeSync;
    fs.writeSync=()=>{throw Object.assign(
      new Error('simulated lock write failure'),{code:'EIO'});};
    try{ assert.throws(()=>uq.enqueue({text:'cipher-u4'},{id:'u4'}),
      /simulated lock write failure/); }
    finally{ fs.writeSync=realWrite2; }
    assert.strictEqual(ulines.length,3);
    assert.ok(ulines[2].includes('EPERM'),ulines[2]);
  } finally{ fs.unlinkSync=realUnlink; }
  if(fs.existsSync(unlinkFile+'.lock')) fs.unlinkSync(unlinkFile+'.lock');
  ok('lock unlink failure warns path+code, ENOENT silent, stale throws');

  // Rename failure + tmp unlink failure: warn via log, old file
  // untouched, original rename error still throws.
  const ruFile=path.join(dir,'queue-rename-unlink.json');
  const rulines=[];
  const ruq=new OfflineQueue(ruFile,{log:(s)=>rulines.push(String(s))});
  ruq.enqueue({text:'cipher-ru1'},{id:'ru1'});
  const rubefore=fs.readFileSync(ruFile,'utf8');
  const realRename2=fs.renameSync, realUnlink2=fs.unlinkSync;
  fs.renameSync=()=>{throw Object.assign(
    new Error('simulated rename failure'),{code:'EIO'});};
  fs.unlinkSync=()=>{throw Object.assign(
    new Error('operation not permitted'),{code:'EPERM'});};
  try{ assert.throws(()=>ruq.enqueue({text:'cipher-ru2'},{id:'ru2'}),
    /simulated rename failure/); }
  finally{ fs.renameSync=realRename2; fs.unlinkSync=realUnlink2; }
  assert.strictEqual(fs.readFileSync(ruFile,'utf8'),rubefore);
  // tmp unlink warn + lock finally unlink warn (both mocked EPERM).
  assert.strictEqual(rulines.length,2);
  assert.ok(rulines[0].includes('tmp 文件 unlink 失败')&&
    rulines[0].includes('EPERM'),rulines[0]);
  assert.ok(rulines[1].includes('锁文件 unlink 失败'),rulines[1]);
  assert.ok(!rulines[0].includes('cipher-ru2'),rulines[0]);
  for(const f of fs.readdirSync(dir)
    .filter(f=>f.startsWith('queue-rename-unlink.json.tmp-')))
    fs.unlinkSync(path.join(dir,f));
  ok('rename+tmp unlink failure warns, old queue untouched');

  { // Dedup corrupt state log: code/name only, no JSON excerpt/ids
    const {Dedup}=require('./reliability');
    const f=path.join(dir,'dedup-corrupt.json');
    fs.writeFileSync(f,'{pasted-secret');
    const lines=[];
    new Dedup(10,{file:f,log:m=>lines.push(m)});
    assert.strictEqual(lines.length,1);
    assert.ok(!lines[0].includes('pasted-secret'),lines[0]);
    ok('dedup corrupt state logs code/name only, no excerpt');
  }
  { // Direct construction guards: lock fields (G5). NaN timeout
    // must not wait forever, stale<=0 must not steal a live lock.
    const gf=path.join(dir,'guard.json');
    const g=new OfflineQueue(gf,{lockTimeoutMs:NaN,lockStaleMs:-1,log:'x'});
    assert.strictEqual(g.lockTimeoutMs,5000);
    assert.strictEqual(g.lockStaleMs,10000);
    assert.strictEqual(new OfflineQueue(gf,{lockTimeoutMs:0}).lockTimeoutMs,0);
    assert.strictEqual(new OfflineQueue(gf,{lockTimeoutMs:1e9}).lockTimeoutMs,60000);
    assert.strictEqual(new OfflineQueue(gf,{lockStaleMs:0}).lockStaleMs,10000);
    assert.strictEqual(new OfflineQueue(gf,{lockStaleMs:1e9}).lockStaleMs,300000);
    assert.strictEqual(new OfflineQueue(gf,null).lockTimeoutMs,5000);
    assert.throws(()=>new OfflineQueue(42),TypeError);
    // Fresh live lock + staleMs=0 (falls back): times out, not stolen.
    fs.writeFileSync(gf+'.lock','999999');
    assert.throws(()=>new OfflineQueue(gf,{lockTimeoutMs:100,lockStaleMs:0}),
      e=>e.code==='QUEUE_LOCK_TIMEOUT');
    fs.unlinkSync(gf+'.lock');
    ok('queue lock field direct construction guards (G5)');
  }

  // G11: enqueue id contract + _load attempts>=0 quarantine.
  {
    const f2=path.join(dir,'g11.json');
    const q2=new OfflineQueue(f2);
    const gen=q2.enqueue({text:'x'});
    assert.ok(typeof gen.id==='string'&&gen.id.length>0);
    q2.enqueue({text:'y'},{id:'custom-1'});
    const before=fs.readFileSync(f2);
    for(const bad of [123,{},null,'',0,true,[]])
      assert.throws(()=>q2.enqueue({text:'z'},{id:bad}),TypeError,String(bad));
    // Poison id throws before _mutate: file bytes unchanged.
    assert.ok(fs.readFileSync(f2).equals(before));
    // Custom id survives restart.
    const q3=new OfflineQueue(f2);
    assert.ok(q3.list().some(i=>i.id==='custom-1'));
    // attempts=-100 in file: whole file quarantined, start empty.
    const f3=path.join(dir,'g11-neg.json');
    fs.writeFileSync(f3,JSON.stringify({version:1,dead:[],items:[
      {id:'a',payload:{},attempts:-100}]}));
    const q4=new OfflineQueue(f3,{log:()=>{}});
    assert.strictEqual(q4.size,0);
    assert.ok(q4.corruptBackup&&fs.existsSync(q4.corruptBackup));
    ok('queue enqueue id contract + attempts quarantine (G11)');
  }
  // G31: malformed payload/opts rejected before any disk write;
  // ack/drop/recordFailure malformed id returns null, head intact.
  {
    const f=path.join(dir,'g31.json'); const q=new OfflineQueue(f);
    q.enqueue({text:'cipher-g31'},{id:'g31-1'});
    const before=fs.readFileSync(f,'utf8');
    for(const bad of [null,42,true,[],''])
      assert.throws(()=>q.enqueue(bad),TypeError,String(bad));
    for(const bad of [null,42,'x',[]])
      assert.throws(()=>q.enqueue({text:'x'},bad),TypeError,String(bad));
    assert.strictEqual(fs.readFileSync(f,'utf8'),before);
    assert.strictEqual(q.size,1);
    for(const bad of [null,42,{},[]]){
      assert.strictEqual(q.ack(bad),null);
      assert.strictEqual(q.drop(bad),null);
      assert.strictEqual(q.recordFailure(bad),null);
    }
    assert.strictEqual(q.peek().id,'g31-1');
    ok('G31 enqueue payload/opts guards, ack/drop/recordFailure null');
  }
  // G34: throwing log swallowed; corrupt quarantine still lands.
  {
    const f=path.join(dir,'g34.json');
    fs.writeFileSync(f,'not json');
    const q=new OfflineQueue(f,{log:()=>{throw new Error('log boom');}});
    assert.strictEqual(q.size,0);
    assert.ok(q.corruptBackup&&fs.existsSync(q.corruptBackup));
    q.enqueue({text:'cipher-g34'},{id:'g34-1'});
    assert.strictEqual(q.size,1);
    ok('G34 throwing log swallowed, quarantine lands');
  }
  // G35: opts getter throw = not provided, siblings survive;
  // readable malformed keeps TypeError.
  {
    const boom=()=>{throw new Error('SECRET');};
    const g=(o,n)=>Object.defineProperty(o,n,{get:boom,enumerable:true});
    const q=new OfflineQueue(path.join(dir,'g35.json'),g({maxRetries:2},'max'));
    assert.strictEqual(q.max,1000); assert.strictEqual(q.maxRetries,2);
    assert.throws(()=>new OfflineQueue(path.join(dir,'g35b.json'),{max:null}),TypeError);
    const item=q.enqueue({text:'x'},g({},'id'));
    assert.ok(typeof item.id==='string'&&item.id);
    assert.throws(()=>q.enqueue({text:'x'},{id:42}),TypeError);
    ok('G35 queue opts getter guards');
  }

  // G45: read APIs read-only, contract quarantine, toJSON recheck.
  {
    const f=path.join(dir,'g45.json');
    const q=new OfflineQueue(f);
    q.enqueue({text:'x'},{id:'keep'});
    fs.writeFileSync(f,'corrupt{');
    assert.strictEqual(q.peek().id,'keep'); // old copy, no rename
    assert.ok(fs.existsSync(f));
    assert.strictEqual(q.size,1);
    q.enqueue({text:'y'},{id:'new'}); // mutate quarantines under lock
    assert.ok(q.corruptBackup&&fs.existsSync(q.corruptBackup));
    assert.throws(()=>q.enqueue({toJSON:()=>42}),TypeError);
    assert.throws(()=>q.enqueue({toJSON:()=>[1]}),TypeError);
    assert.strictEqual(new OfflineQueue(
      path.join(dir,'g45arr.json'),[1,2]).max,1000);
    const {proxy,revoke}=Proxy.revocable({},{}); revoke();
    assert.throws(()=>new OfflineQueue(
      path.join(dir,'g45rev.json'),proxy),/queue options/);
    // Duplicate id / poison payload in file: whole-file quarantine,
    // original kept; over-max alone does not quarantine.
    const dup=path.join(dir,'g45dup.json');
    fs.writeFileSync(dup,JSON.stringify({version:1,dead:[],
      items:[{id:'a',payload:{x:1},attempts:0},
             {id:'a',payload:{x:2},attempts:0}]}));
    const qd=new OfflineQueue(dup);
    assert.strictEqual(qd.size,0);
    assert.ok(qd.corruptBackup&&fs.existsSync(qd.corruptBackup));
    const over=path.join(dir,'g45over.json');
    fs.writeFileSync(over,JSON.stringify({version:1,dead:[],
      items:[{id:'a',payload:{x:1},attempts:0},
             {id:'b',payload:{x:2},attempts:0}]}));
    const qo=new OfflineQueue(over,{max:1});
    assert.strictEqual(qo.size,2);
    assert.throws(()=>qo.enqueue({x:3}),/full/);
    ok('G45 queue read-only/contract/toJSON/opts guards');
  }
  // G49 enqueueMany atomic: all-or-none under cap/validation.
  {
    const q=new OfflineQueue(path.join(dir,'g49.json'),{max:2});
    const items=q.enqueueMany([{payload:{x:1},id:'a'},{payload:{x:2},id:'b'}]);
    assert.strictEqual(items.length,2); assert.strictEqual(q.size,2);
    assert.throws(()=>q.enqueueMany([{payload:{x:3},id:'c'}]),
      e=>e.code==='QUEUE_FULL');
    assert.strictEqual(q.size,2);
    const q2=new OfflineQueue(path.join(dir,'g49b.json'),{max:10});
    assert.throws(()=>q2.enqueueMany(
      [{payload:{x:1},id:'a'},{payload:42,id:'b'}]),TypeError);
    assert.strictEqual(q2.size,0,'invalid batch lands zero');
    assert.throws(()=>q2.enqueueMany(
      [{payload:{x:1},id:'a'},{payload:{x:2},id:'a'}]),TypeError);
    assert.strictEqual(q2.size,0);
    // idempotent existing id in batch: no duplicate, fresh lands.
    q2.enqueue({x:0},{id:'a'});
    q2.enqueueMany([{payload:{x:9},id:'a'},{payload:{x:2},id:'b'}]);
    assert.strictEqual(q2.size,2);
    ok('G49 enqueueMany atomic all-or-none');
  }
  console.log('queue-test: all '+passed+' tests passed');
}finally{
  fs.rmSync(dir,{recursive:true,force:true});
}
