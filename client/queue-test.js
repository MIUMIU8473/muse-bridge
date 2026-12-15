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
  // and the queue keeps working afterwards.
  const corruptFile=path.join(dir,'corrupt.json');
  fs.writeFileSync(corruptFile,'not json{');
  const cq=new OfflineQueue(corruptFile);
  assert.strictEqual(cq.size,0);
  assert.ok(cq.corruptBackup&&fs.existsSync(cq.corruptBackup));
  assert.strictEqual(fs.readFileSync(cq.corruptBackup,'utf8'),'not json{');
  cq.enqueue({text:'cipher-e'},{id:'e1'});
  assert.strictEqual(new OfflineQueue(corruptFile).peek().id,'e1');
  ok('corrupt file quarantined and queue recovers');

  // Non-JSON payloads are rejected instead of being stored as null.
  assert.throws(()=>cq.enqueue(undefined),TypeError);
  assert.throws(()=>cq.enqueue(()=>{}),TypeError);
  ok('non-JSON-serializable payload rejected');

  console.log('queue-test: all '+passed+' tests passed');
}finally{
  fs.rmSync(dir,{recursive:true,force:true});
}
