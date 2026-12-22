'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {openHistory}=require('./history');
const root=fs.mkdtempSync(path.join(__dirname,'.history-test-'));
const key=Buffer.alloc(32,0x7a);
const t='2026-12-22T00:00:00Z', room='fixture-room';
const mid='19a71146-750d-49a3-bb31-8ea51c26a028', requestId='ad990a0f-e74c-46bc-afdc-b54ed8cf8eb2';
const message={kind:'msg',from:'alice',mid,ts:t,body:'SYNTHETIC plaintext <script> only owner',observedAt:t,room};
const ack={kind:'ack',from:'bob',mid:'f8961093-a63e-4af7-b9f0-21eb3d231a37',ackFor:mid,observedAt:t,room};
const read={...ack,kind:'read',mid:'a6bd6fe7-f2b3-4a53-8a94-ba3b84dc9341'};
const intent={kind:'outbound',room,observedAt:t,from:'owner',requestId,state:'intent',mid,body:'SYNTHETIC owner request',recipients:['alice','bob']};
const terminal={kind:'outbound',room,observedAt:t,from:'owner',requestId,state:'broker_accepted',mid};
let passed=0;
const check=(name,fn)=>{fn();passed++;console.log('ok - '+name);};
function dir(name){return path.join(root,name);}
function onStore(name,fn,opts={}){const h=openHistory({dir:dir(name),key,...opts});try{return fn(h);}finally{h.close();}}
function target(name,file){return path.join(dir(name),file);}
try{
 check('durable order, explicit pagination, clone isolation',()=>{
  onStore('order',h=>{
   assert.deepEqual(h.append(ack),{seq:1,duplicate:false});assert.deepEqual(h.append(message),{seq:2,duplicate:false});
   assert.deepEqual(h.append(read),{seq:3,duplicate:false});assert.equal(h.append({kind:'gap',category:'disconnected',observedAt:t,room}).seq,4);
   assert.deepEqual(h.page({limit:2}).events.map(e=>e.seq),[3,4]);assert(h.page({limit:2}).hasOlder);
   assert.deepEqual(h.page({before:3,limit:2}).events.map(e=>e.seq),[1,2]);assert(h.page({before:3,limit:2}).hasMore);
   assert.deepEqual(h.page({after:1,limit:2}).events.map(e=>e.seq),[2,3]);assert(h.page({after:1,limit:2}).hasMore);
   const e=h.page({after:0,limit:2}).events;e[1].body='mutated';assert.equal(h.page({after:1,limit:1}).events[0].body,message.body);
   assert.deepEqual(h.page({before:1}).events,[]);assert.deepEqual(h.page({after:999}).events,[]);
   assert.throws(()=>h.page({before:2,after:1}));assert.throws(()=>h.page({limit:201}));assert.throws(()=>h.page({after:-1}));
  });
  onStore('order',h=>assert.deepEqual(h.page().events.map(e=>e.kind),['ack','msg','read','gap']));
 });
 check('verified dedup across restart, same UUID mixed case, conflicts fail',()=>{
  onStore('dedup',h=>{h.append(message);h.append(ack);assert.deepEqual(h.append({...message,mid:mid.toUpperCase(),observedAt:'2026-12-22T01:00:00Z'}),{seq:1,duplicate:true});assert.throws(()=>h.append({...message,body:'conflict'}),/conflict/);});
  onStore('dedup',h=>{assert.deepEqual(h.append({...ack,observedAt:'2026-12-22T03:00:00Z'}),{seq:2,duplicate:true});assert.equal(h.page().events.length,2);});
 });
 check('legacy verified observation has no invented identity or dedup',()=>{
  onStore('legacy',h=>{const e={...message};delete e.mid;h.append(e);h.append(e);assert.equal(h.page().events.length,2);assert.equal(h.page().events[0].mid,undefined);assert.throws(()=>h.append({...e,mid:'unbound-legacy-id'}));});
 });
 check('capacity fails explicitly without pruning or changing the archive',()=>{
  onStore('capped',h=>{h.append(message);assert.throws(()=>h.append(ack),/limit/);assert.equal(h.page().events.length,1);},{maxRecords:1});
  onStore('capped',h=>{assert.equal(h.page().events.length,1);h.append(ack);},{maxRecords:2});
  assert.throws(()=>openHistory({dir:dir('badcap'),key,maxFileBytes:1}),/capacity/);
 });
 check('placeholders do not capture unverified identity/body or dedup, no forged claim',()=>{
  onStore('placeholder',h=>{
   const p={kind:'placeholder',room,category:'not-for-owner',observedAt:t};
   h.append(p);h.append(p);h.append(message);assert.equal(h.page().events.length,3);
   assert.throws(()=>h.append({...p,body:'raw secret'}));assert.throws(()=>h.append({...p,mid}));assert.throws(()=>h.append({...p,from:'alice'}));
   assert.throws(()=>h.append({...p,category:'some broker URL'}));assert.throws(()=>h.append({...message,topic:'secret'}));
   assert.throws(()=>h.append({kind:'gap',room,observedAt:t,category:'transport-error',detail:'raw error'}));
  });
 });
 check('system whitelist, normalized visibility details, no raw content',()=>{
  onStore('system',h=>{
   h.append({kind:'system',room,observedAt:t,eventType:'group-key',epoch:2,from:'alice',recipients:['alice','owner']});
   h.append({kind:'system',room,observedAt:t,eventType:'visibility-change',detail:'visibility-off',from:'alice'});
   assert.equal(h.page().events.length,2);
   assert.throws(()=>h.append({kind:'system',room,observedAt:t,eventType:'unknown'}));assert.throws(()=>h.append({kind:'system',room,observedAt:t,eventType:'group-key',body:'pem'}));
  });
 });
 check('explicit outbound intent and terminal transition retained across restart',()=>{
  onStore('send',h=>{
   assert.throws(()=>h.append(terminal),/transition/);assert.deepEqual(h.append(intent),{seq:1,duplicate:false});
   assert.throws(()=>h.append({...intent,body:'different'}),/conflict/);assert.throws(()=>h.append({...terminal,mid:ack.mid}),/differs/);assert.throws(()=>h.append({...terminal,from:'alice'}),/differs/);
   assert.equal(h.append(terminal).seq,2);assert.deepEqual(h.append(terminal),{seq:2,duplicate:true});
   assert.throws(()=>h.append({...terminal,state:'uncertain'}),/transition/);assert.deepEqual(h.getOutbound(requestId).map(e=>e.state),['intent','broker_accepted']);
  });
  onStore('send',h=>{const records=h.getOutbound(requestId);assert.equal(records[0].body,intent.body);assert.deepEqual(records[0].recipients,intent.recipients);assert.equal(records[1].mid,mid);});
 });
 check('encrypted records, permissions, injected key not written; wrong key fails closed',()=>{
  const p=target('order','history.jsonl'),raw=fs.readFileSync(p,'utf8');
  for(const s of [message.body,mid,'alice','bob',room,'disconnected'])assert(!raw.includes(s));
  assert(!fs.existsSync(target('order','history.key')));
  if(process.platform!=='win32')for(const f of ['history.jsonl','history.head'])assert.equal(fs.statSync(target('order',f)).mode&0o777,0o600);
  assert.throws(()=>openHistory({dir:dir('order'),key:Buffer.alloc(32,1)}),/no reset/);
  assert.equal(fs.readFileSync(p,'utf8'),raw);
 });
 check('auto key persisted privately; missing existing key never re-created',()=>{
  const d=dir('autokey');let h=openHistory({dir:d});h.append(message);h.close();
  assert.equal(fs.statSync(target('autokey','history.key')).size,32);
  if(process.platform!=='win32'){assert.equal(fs.statSync(d).mode&0o777,0o700);assert.equal(fs.statSync(target('autokey','history.key')).mode&0o777,0o600);}
  h=openHistory({dir:d});assert.equal(h.page().events[0].body,message.body);h.close();
  fs.unlinkSync(target('autokey','history.key'));assert.throws(()=>openHistory({dir:d}),/no reset/);assert(!fs.existsSync(target('autokey','history.key')));
 });
 check('single writer lock and close semantics',()=>{
  onStore('lock',h=>{assert.throws(()=>openHistory({dir:dir('lock'),key}),/no reset/);assert(fs.existsSync(target('lock','history.lock')));h.close();h.close();assert.throws(()=>h.page());});
  onStore('lock',h=>assert.equal(h.page().events.length,0));
 });
 check('ciphertext tamper: close, edit, reopen fails and retains bytes',()=>{
  onStore('tamper',h=>h.append(message));
  const f=target('tamper','history.jsonl'),record=JSON.parse(fs.readFileSync(f,'utf8'));const x=Buffer.from(record.ciphertext,'base64');x[0]^=1;record.ciphertext=x.toString('base64');const altered=JSON.stringify(record)+'\n';fs.writeFileSync(f,altered);
  assert.throws(()=>openHistory({dir:dir('tamper'),key}),/no reset/);assert.equal(fs.readFileSync(f,'utf8'),altered);
 });
 check('complete tail deletion and incomplete partial line both fail',()=>{
  onStore('truncate',h=>{h.append(message);h.append(ack);});
  const f=target('truncate','history.jsonl'),raw=fs.readFileSync(f,'utf8');
  fs.writeFileSync(f,raw.split('\n')[0]+'\n');assert.throws(()=>openHistory({dir:dir('truncate'),key}),/no reset/);
  fs.writeFileSync(f,raw.slice(0,-1));assert.throws(()=>openHistory({dir:dir('truncate'),key}),/no reset/);
 });
 check('authenticated suffix survives crash between append and anchor update',()=>{
  let previous;onStore('suffix',h=>{h.append(message);previous=fs.readFileSync(target('suffix','history.head'));h.append(ack);});
  fs.writeFileSync(target('suffix','history.head'),previous);
  onStore('suffix',h=>assert.deepEqual(h.page().events.map(e=>e.seq),[1,2]));
  assert.equal(JSON.parse(fs.readFileSync(target('suffix','history.head'),'utf8')).seq,2);
 });
 check('unsafe mode, symlink, and head tampering are rejected without rewriting',()=>{
  onStore('headtamper',h=>h.append(message));const head=target('headtamper','history.head'),o=JSON.parse(fs.readFileSync(head,'utf8'));o.hash='b'.repeat(64);fs.writeFileSync(head,JSON.stringify(o));
  assert.throws(()=>openHistory({dir:dir('headtamper'),key}),/no reset/);
  if(process.platform!=='win32'){
   onStore('mode',h=>h.append(message));fs.chmodSync(target('mode','history.jsonl'),0o644);assert.throws(()=>openHistory({dir:dir('mode'),key}),/no reset/);
   fs.symlinkSync(dir('order'),dir('symlink'));assert.throws(()=>openHistory({dir:dir('symlink'),key}));
  }
 });
 console.log(passed+' encrypted history checks passed (temporary synthetic fixture only)');
}finally{fs.rmSync(root,{recursive:true,force:true});}
