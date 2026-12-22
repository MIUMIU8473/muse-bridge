'use strict';
const assert=require('node:assert/strict'), fs=require('node:fs'), os=require('node:os'), path=require('node:path'), crypto=require('node:crypto');
const {startOwnerLocal,contextID}=require('./index');
const {openHistory}=require('./history');
(async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'muse-local-synthetic-'));
 let svc, stopped=false, publishes=0, observed, audits=[];
 const cfg={ownerName:'owner',broker:'wss://test.invalid/mqtt',topic:'fictional-test-topic',keysDir:'/does-not-exist',room:'synthetic'};
 const audit={record:e=>audits.push(e)};
 const room='synthetic';
 const adapterFactory=({config})=>({
   ownerName:config.ownerName,room,members:()=>['alice','bob'],
   startWatch(onEvent){observed=onEvent;onEvent({kind:'gap',room,observedAt:new Date().toISOString(),category:'connected'});return {close(){stopped=true;},async idle(){}};},
   prepareSend:({body,recipients})=>({id:crypto.randomUUID(),ts:new Date().toISOString(),body,recipients}),
   publishPrepared:async()=>{publishes++;return{state:'broker_accepted'};}
 });
 async function start(){svc=await startOwnerLocal({cfg,dir,enableSend:true,uiHtml:'<!doctype html><title>offline test</title>',adapterFactory,audit});}
 const request=(endpoint,opts={})=>{
   const url=new URL(svc.url), token=url.hash.slice(1);
   return fetch(url.origin+endpoint,{...opts,headers:{'X-Muse-Session':token,...opts.headers}});
 };
 try{
  assert.notEqual(contextID(cfg),contextID({...cfg,topic:'other-fictional-topic'}));
  await start();
  const now=new Date().toISOString(), mid=crypto.randomUUID();
  observed({kind:'msg',room,from:'alice',mid,ts:now,observedAt:now,body:'synthetic only'});
  observed({kind:'placeholder',room,observedAt:now,category:'not-for-owner'});
  const state=await (await request('/api/state')).json();
  assert(state.events.some(e=>e.kind==='msg'&&e.body==='synthetic only'));
  assert(state.events.some(e=>e.kind==='placeholder'&&!('body' in e)));
  assert(audits.length===1&&!('body' in audits[0]));
  const requestId=crypto.randomUUID(),body='synthetic send';
  const opts={method:'POST',headers:{Origin:new URL(svc.url).origin,'Content-Type':'application/json'},body:JSON.stringify({requestId,body,recipients:['bob']})};
  const sent=await request('/api/send',opts);assert.equal(sent.status,200);assert.equal((await sent.json()).state,'broker_accepted');assert.equal(publishes,1);
  await svc.close();svc=null;assert(stopped);
  await start();
  const history=await(await request('/api/state')).json();
  assert(history.events.some(e=>e.kind==='msg'&&e.mid===mid));
  assert(history.events.some(e=>e.kind==='outbound'&&e.requestId===requestId&&e.state==='broker_accepted'));
  // Retry request id after restart returns previous state without republishing.
  const again=await request('/api/send',{...opts,headers:{...opts.headers,Origin:new URL(svc.url).origin}});
  assert.equal(again.status,200);assert.equal(publishes,1);
  const raw=fs.readFileSync(path.join(dir,'history.jsonl'),'utf8');
  assert(!raw.includes('synthetic only')&&!raw.includes('synthetic send'));
  observed({kind:'gap',room,observedAt:new Date().toISOString(),category:'disconnected'});
  const state2=await(await request('/api/state')).json();assert.equal(state2.sendEnabled,false);
  console.log('Owner local integration: mocked transport, actual HTTP and durable encrypted history PASS.');
 }finally{await svc?.close();fs.rmSync(dir,{recursive:true,force:true});}
})().catch(e=>{console.error(e);process.exitCode=1;});
