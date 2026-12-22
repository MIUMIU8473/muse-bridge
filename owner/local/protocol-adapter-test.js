'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),c=require('node:crypto');
const {EventEmitter}=require('node:events');
const {createOwnerProtocolAdapter}=require('./protocol-adapter');
const repoRoot=process.env.MUSE_REPO_ROOT||path.resolve(__dirname,'../..');
const crypto=require(path.join(repoRoot,'client/crypto'));
const owner=require(path.join(repoRoot,'client/owner'));
const groupwire=require(path.join(repoRoot,'client/groupwire'));
const presence=require(path.join(repoRoot,'client/presence'));
const root=fs.mkdtempSync(path.join(__dirname,'.adapter-test-'));
const broker='wss://localhost:9443/mqtt', topic='test-adapter-isolated-abcd-1234';
const cfg={broker,topic,ownerName:'owner',keysDir:path.join(root,'owner'),logicalRoom:'local-test'};
const dirs={owner:cfg.keysDir,alice:path.join(root,'alice'),bob:path.join(root,'bob'),charlie:path.join(root,'charlie')};
const ident={};
let passed=0;
async function check(label,fn){await fn();passed++;console.log('ok - '+label);}
function mk(from,to,inner,bind=true){
 const id=c.randomUUID(),ts=new Date().toISOString();
 const rec=Object.fromEntries(to.map(n=>[n,ident[n].publicKeys.x25519]));
 const text=crypto.encryptForRecipients(JSON.stringify(inner),ident[from].keys,from,rec,bind?{id,ts}:undefined);
 return {from,id,ts,text};
}
function observe(adapter,x){return adapter.observe(JSON.stringify(x));}
class Fake extends EventEmitter {
 constructor(){super();this.subs=[];this.pubs=[];this.ended=false;}
 subscribe(topics,opts,cb){this.subs.push(topics);assert.equal(opts.qos,1);if(cb)cb(null);}
 unsubscribe(){}
 publish(topic,body,opts,cb){this.pubs.push({topic,body,opts});if(cb)cb(null);}
 end(){this.ended=true;}
}
(async()=>{
 try {
 for(const n of Object.keys(dirs))ident[n]=owner.joinOwner({name:n,keysDir:dirs[n]});
 for(const from of Object.keys(dirs))for(const to of Object.keys(dirs))if(from!==to)
   fs.copyFileSync(ident[from].publicKeysPath,path.join(dirs[to],from+'-public-keys.json'));
 let publishCount=0;
 const a=createOwnerProtocolAdapter({config:cfg,repoRoot,publish:async()=>{publishCount++;}});
 await check('explicit send uses actual signed owner wrap, typed message, exact selected recipient',async()=>{
   const p=a.prepareSend({body:'synthetic message',recipients:['alice']});
   assert.deepEqual(Object.keys(crypto.parsePayload(p.envelope.text).wraps).sort(),['alice','owner']);
   const t=crypto.decryptAsRecipient(p.envelope.text,ident.alice.keys,'alice',ident.owner.publicKeys.ed25519,{expectFrom:'owner',expectId:p.id,requireBinding:true});
   assert.deepEqual(JSON.parse(t),{type:'msg',body:'synthetic message'});
   const t2=crypto.decryptAsRecipient(p.envelope.text,ident.owner.keys,'owner',ident.owner.publicKeys.ed25519,{expectFrom:'owner',expectId:p.id});
   assert.equal(JSON.parse(t2).body,'synthetic message');
   assert.deepEqual(await a.publishPrepared(p),{id:p.id,state:'broker_accepted'});
   await assert.rejects(a.publishPrepared(p));assert.equal(publishCount,1);
 });
 await check('reject absent empty self-only duplicate and unknown recipients without publishing',()=>{
   for(const recipients of [undefined,[],['owner'],['alice','alice'],['other']])
     assert.throws(()=>a.prepareSend({body:'x',recipients}));
   assert.equal(publishCount,1);
 });
 await check('unknown publish outcome cannot be retried or falsely acknowledged',async()=>{
   const b=createOwnerProtocolAdapter({config:cfg,repoRoot,publish:async()=>{throw Error('test');}});
   const p=b.prepareSend({body:'x',recipients:['alice']});
   assert.equal((await b.publishPrepared(p)).state,'uncertain');await assert.rejects(b.publishPrepared(p));
 });
 await check('verified signed identity, bound ID, signed creation time; tampered outer cannot squat',()=>{
   const x=mk('alice',['owner'],{type:'msg',body:'allowed'});
   const forged={...x,id:c.randomUUID()};assert.equal(observe(a,forged).kind,'placeholder');
   const tamperedTime={...x,ts:'1999-01-01T00:00:00Z'};
   const r=observe(a,tamperedTime);assert.equal(r.kind,'msg');assert.equal(r.body,'allowed');
   assert.equal(r.from,'alice');assert.equal(r.mid,x.id);assert.equal(r.ts,x.ts);
   assert.equal(observe(a,x),null);
 });
 await check('legacy signed body remains readable but unsigned outer ID/time are not archived',()=>{
   const x=mk('alice',['owner'],{type:'msg',body:'legacy'},false);
   const old=process.env.MB_REQUIRE_INNER_BINDING;
   try {
     process.env.MB_REQUIRE_INNER_BINDING='1';assert.equal(observe(a,x).kind,'placeholder');
     delete process.env.MB_REQUIRE_INNER_BINDING;
     assert.equal(observe(a,x).kind,'placeholder',
       'unset env defaults to requireBinding');
     process.env.MB_REQUIRE_INNER_BINDING='0';const r=observe(a,x);
     assert.equal(r.kind,'msg');assert.equal(r.body,'legacy');assert.equal(r.mid,undefined);assert.equal(r.ts,undefined);
   } finally {if(old===undefined)delete process.env.MB_REQUIRE_INNER_BINDING;else process.env.MB_REQUIRE_INNER_BINDING=old;}
 });
 await check('private and unsigned data never persist body or forged sender/ID',()=>{
   const x=mk('alice',['bob'],{type:'msg',body:'PRIVATE'});
   const y=observe(a,x);assert.equal(y.kind,'placeholder');assert.equal(y.category,'not-for-owner');
   assert.equal(y.body,undefined);assert.equal(y.from,undefined);assert.equal(y.mid,undefined);
   const z=observe(a,{...x,text:'UNSIGNED'});assert.equal(z.kind,'placeholder');assert.equal(z.body,undefined);
   assert.equal(observe(a,{...x,from:'unknown'}).category,'unknown-sender');
 });
 await check('receipt correlation requires signed actor, freshness and UUID target',()=>{
   const id=c.randomUUID(),ts=new Date().toISOString();
   const ack=observe(a,mk('alice',['owner'],{type:'ack',from:'alice',ack_id:id,ts}));
   assert.equal(ack.kind,'ack');assert.equal(ack.ackFor,id);
   const read=observe(a,mk('alice',['owner'],{type:'read',from:'alice',read_id:id,ts}));
   assert.equal(read.kind,'read');assert.equal(read.ackFor,id);
   const spoof=observe(a,mk('alice',['owner'],{type:'ack',from:'bob',ack_id:id,ts}));
   assert.equal(spoof.category,'invalid-receipt');assert.equal(spoof.ackFor,undefined);
   const stale=observe(a,mk('alice',['owner'],{type:'read',from:'alice',read_id:id,ts:'2000-01-01T00:00:00Z'}));
   assert.equal(stale.category,'invalid-receipt');
 });
 await check('real group distribution and group message through existing groupwire',()=>{
   const b=createOwnerProtocolAdapter({config:{...cfg,room:'test-room',members:'alice,owner'},repoRoot});
   assert.deepEqual(b.members(),[]);assert.throws(()=>b.prepareSend({body:'x',recipients:['alice']}));
   const g=groupwire.openGroup({MB_ROOM:'test-room',MB_MEMBERS:'alice,owner'},{keysDir:dirs.alice,self:'alice'});
   const p=groupwire.prepareGroupSend(g,JSON.stringify({type:'msg',body:'owner-readable group'}),{rotate:'init',members:['alice','owner']});
   const dist={from:'alice',id:p.distributionIds[0],ts:new Date().toISOString(),text:p.distributions[0]};
   const m={from:'alice',id:p.id,ts:new Date().toISOString(),text:p.text};
   const keyEvent=observe(b,dist);assert.equal(keyEvent.eventType,'group-key');assert.equal(keyEvent.epoch,1);assert.deepEqual(keyEvent.recipients,['alice','owner']);assert.equal(observe(b,m).body,'owner-readable group');assert.deepEqual(b.members().map(x=>x.id),['alice']);
 });
 await check('room UI guard denies no epoch, removed member, and new member outside static allowlist',()=>{
   const ring={currentEpoch:0,members:[]};
   const actualOwner=require(path.join(repoRoot,'owner/owner'));
   // Inject only the trusted-ring output of successful groupwire handling;
   // actual group signature/decryption verified separately above. This
   // test is not an end-to-end join or leave authorization test.
   const mock={...actualOwner,openOwnerGroup:()=>({ctx:{ring}})};
   const b=createOwnerProtocolAdapter({config:{...cfg,room:'mock-member-room',members:'alice,bob,owner'},repoRoot,modules:{owner:mock}});
   assert.deepEqual(b.members(),[]);assert.throws(()=>b.prepareSend({body:'x',recipients:['alice']}));
   ring.currentEpoch=1;ring.members=['alice','bob','owner'];
   assert.deepEqual(b.members().map(x=>x.id),['alice','bob']);
   ring.currentEpoch=2;ring.members=['alice','owner'];
   assert.deepEqual(b.members().map(x=>x.id),['alice']);assert.throws(()=>b.prepareSend({body:'x',recipients:['bob']}));
   ring.currentEpoch=3;ring.members=['alice','charlie','owner'];
   assert.deepEqual(b.members().map(x=>x.id),['alice']);assert.throws(()=>b.prepareSend({body:'x',recipients:['charlie']}));
   assert.ok(b.prepareSend({body:'x',recipients:['alice']}));
 });
 await check('watch only subscribes, validates signed presence, archives message and drains on close',async()=>{
   const fake=new Fake(),events=[];
   const a2=createOwnerProtocolAdapter({config:cfg,repoRoot,modules:{mqtt:{connect(){return fake;}},HttpsProxyAgent:class{}}});
   const w=a2.startWatch(e=>events.push(e));
   fake.emit('connect');
   const pp=presence.presenceTopic(topic,null,0,'alice');
   const sign=presence.signPresence({from:'alice',state:'ready',ts:new Date().toISOString(),bootId:'test-boot',seq:1,ttlMs:30000,room:null,epoch:0},ident.alice.keys.selfEd);
   fake.emit('message',pp,Buffer.from(sign));await w.idle();
   const member=a2.members().find(x=>x.id==='alice');assert.equal(member.presence,'ready');assert.equal(member.presenceVerified,true);
   fake.emit('message',topic,Buffer.from(JSON.stringify(mk('alice',['owner'],{type:'msg',body:'queued for drain'}))));
   w.close();await w.idle();
   assert.ok(events.some(e=>e.kind==='msg'&&e.body==='queued for drain'));assert.equal(events.at(-1).category,'disconnected');
   assert.equal(fake.pubs.length,0);assert.equal(a2.members().find(x=>x.id==='alice').presence,'unknown');
 });
 console.log(passed+' checks passed; synthetic local keys + mock MQTT only');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
})().catch(e=>{console.error(e);process.exitCode=1;});
