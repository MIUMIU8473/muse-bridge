'use strict';
const assert=require('node:assert/strict'),http=require('node:http');
const {createOwnerWebServer}=require('./owner-web-server');
const ID='b1893f8e-20ff-4a99-9f14-0048f873feeb';
const MID='c28fabd9-9a76-4f86-812a-33e2d3faa195';
const entries=[];
const history={
 append(e){entries.push({...e,seq:entries.length+1}); return {seq:entries.length,duplicate:false};},
 page({after,before,limit}){
  const rows=entries.filter(e=>(after===undefined||e.seq>after)&&(before===undefined||e.seq<before));
  const events=after!==undefined?rows.slice(0,limit):rows.slice(-limit);
  return {events,hasMore:rows.length>limit&&after!==undefined,hasOlder:rows.length>limit&&after===undefined};
 },
 getOutbound(id){return entries.filter(e=>e.requestId===id);}
};
let pub=0,prep=0;
const adapter={members:()=>['owner','alice'],prepareSend({body,recipients}){prep++;return {id:MID,ts:'2026-12-22T00:00:00.000Z',body,recipients};},async publishPrepared(){assert.equal(entries.at(-1).state,'intent');pub++;return {state:'broker_accepted'};}};
(async()=>{
 const svc=createOwnerWebServer({history,adapter,uiHtml:'<h1>Local owner</h1>',ownerName:'owner',room:'room',enableSend:true});
 const url=new URL(await svc.start()),base=url.origin;
 const send=(data,headers={})=>fetch(base+'/api/send',{method:'POST',headers:{'Content-Type':'application/json','Origin':base,'X-Muse-Session':svc.sessionToken,...headers},body:JSON.stringify(data)});
 const req={requestId:ID,body:'synthetic hello',recipients:['alice']};
 try {
  let r=await fetch(base);assert.equal(r.status,200);assert.equal(r.headers.get('cache-control'),'no-store');assert(!((await r.text()).includes(svc.sessionToken)));
  r=await fetch(base+'/api/state');assert.equal(r.status,403);
  r=await send(req,{Origin:'http://evil.local'});assert.equal(r.status,403);assert.equal(pub,0);
  r=await send(req,{'X-Muse-Session':'0'.repeat(64)});assert.equal(r.status,403);
  r=await fetch(base+'/api/send',{headers:{'X-Muse-Session':svc.sessionToken}});assert.equal(r.status,405);
  r=await send({...req,recipients:[]});assert.equal(r.status,400);
  r=await send({...req,recipients:['owner']});assert.equal(r.status,400);
  r=await send(req);assert.equal(r.status,200);assert.equal((await r.json()).state,'broker_accepted');assert.equal(pub,1);assert.equal(prep,1);
  r=await send(req);assert.equal(r.status,200);assert.equal((await r.json()).state,'broker_accepted');assert.equal(pub,1);
  r=await send({...req,body:'changed'});assert.equal(r.status,409);assert.equal(pub,1);
  r=await fetch(base+'/api/state?after=0&limit=2',{headers:{'X-Muse-Session':svc.sessionToken}});assert.equal(r.status,200);
  const state=await r.json();assert.equal(state.events.length,2);assert.deepEqual(state.members,[{id:'alice'}]);assert.equal(state.events[0].body,req.body);assert.equal(state.sendEnabled,true);
  const denied=await new Promise((resolve,reject)=>{http.get({host:'127.0.0.1',port:url.port,path:'/api/state',headers:{Host:'evil.local','X-Muse-Session':svc.sessionToken}},r=>{r.resume();resolve(r.statusCode);}).on('error',reject);});assert.equal(denied,403);
  await svc.close();
  // Crash mid-send: prior durable intent only; restart returns uncertain, never republishes.
  entries.splice(1,1);
  const again=createOwnerWebServer({history,adapter,uiHtml:'',ownerName:'owner',room:'room',enableSend:true});
  const newBase=new URL(await again.start()).origin;
  try{
    const rr=await fetch(newBase+'/api/send',{method:'POST',headers:{'Content-Type':'application/json',Origin:newBase,'X-Muse-Session':again.sessionToken},body:JSON.stringify(req)});
    assert.equal(rr.status,200);assert.equal((await rr.json()).state,'uncertain');assert.equal(pub,1);
  }finally{await again.close();}
  const readonly=createOwnerWebServer({history,adapter,uiHtml:'',ownerName:'owner'});
  const roBase=new URL(await readonly.start()).origin;
  try{const rr=await fetch(roBase+'/api/send',{method:'POST',headers:{'Content-Type':'application/json',Origin:roBase,'X-Muse-Session':readonly.sessionToken},body:JSON.stringify(req)});assert.equal(rr.status,403);}
  finally{await readonly.close();}
  // Dynamic blocker: prior durable intent remains queryable, new send rejected.
  let healthy=false;
  const guarded=createOwnerWebServer({history,adapter,uiHtml:'',ownerName:'owner',room:'room',enableSend:true,canSend:()=>healthy});
  const guardBase=new URL(await guarded.start()).origin;
  const gHeaders={'Content-Type':'application/json',Origin:guardBase,'X-Muse-Session':guarded.sessionToken};
  const fresh={...req,requestId:'b1893f8e-20ff-4a99-9f14-0048f873feec'};
  try {
    let rr=await fetch(guardBase+'/api/state',{headers:{'X-Muse-Session':guarded.sessionToken}});assert.equal((await rr.json()).sendEnabled,false);
    rr=await fetch(guardBase+'/api/send',{method:'POST',headers:gHeaders,body:JSON.stringify(req)});assert.equal((await rr.json()).state,'uncertain');
    rr=await fetch(guardBase+'/api/send',{method:'POST',headers:gHeaders,body:JSON.stringify(fresh)});assert.equal(rr.status,503);assert.equal(pub,1);
    healthy=true;
    rr=await fetch(guardBase+'/api/state',{headers:{'X-Muse-Session':guarded.sessionToken}});assert.equal((await rr.json()).sendEnabled,true);
  }finally{await guarded.close();}
  // Guard toggles during preparation: no durable intent or publication.
  healthy=true;
  const changing=createOwnerWebServer({history,adapter:{...adapter,prepareSend(args){healthy=false;return adapter.prepareSend(args);}},uiHtml:'',ownerName:'owner',room:'room',enableSend:true,canSend:()=>healthy});
  const chBase=new URL(await changing.start()).origin;
  try{
    const rr=await fetch(chBase+'/api/send',{method:'POST',headers:{'Content-Type':'application/json',Origin:chBase,'X-Muse-Session':changing.sessionToken},body:JSON.stringify(fresh)});
    assert.equal(rr.status,503);assert.equal(pub,1);assert.equal(history.getOutbound(fresh.requestId).length,0);
  }finally{await changing.close();}
  // Archive fails before publish; service permanently blocks new sends until restart.
  let archiveFaultCalls=0;
  const broken=createOwnerWebServer({history:{...history,append(){throw new Error('synthetic archive fault');}},adapter,uiHtml:'',ownerName:'owner',room:'room',enableSend:true,onArchiveFault(){archiveFaultCalls++;}});
  const brBase=new URL(await broken.start()).origin, brHeaders={'Content-Type':'application/json',Origin:brBase,'X-Muse-Session':broken.sessionToken};
  try{
    let rr=await fetch(brBase+'/api/send',{method:'POST',headers:brHeaders,body:JSON.stringify(fresh)});assert.equal(rr.status,500);assert.equal(pub,1);assert.equal(archiveFaultCalls,1);
    rr=await fetch(brBase+'/api/state',{headers:{'X-Muse-Session':broken.sessionToken}});const st=await rr.json();assert.equal(st.sendEnabled,false);assert.equal(st.connection.state,'recording-failed');
    rr=await fetch(brBase+'/api/send',{method:'POST',headers:brHeaders,body:JSON.stringify(req)});assert.equal((await rr.json()).state,'uncertain');assert.equal(archiveFaultCalls,1);
    rr=await fetch(brBase+'/api/send',{method:'POST',headers:brHeaders,body:JSON.stringify(fresh)});assert.equal(rr.status,503);assert.equal(archiveFaultCalls,1);
  }finally{await broken.close();}
  let terminalFaultCalls=0;
  const terminal=createOwnerWebServer({history:{...history,append(e){if(e.state!=='intent')throw new Error('synthetic terminal fault');return history.append(e);}},adapter,uiHtml:'',ownerName:'owner',room:'room',enableSend:true,onArchiveFault(){terminalFaultCalls++;}});
  const teBase=new URL(await terminal.start()).origin,teHeaders={'Content-Type':'application/json',Origin:teBase,'X-Muse-Session':terminal.sessionToken};
  try{
    let rr=await fetch(teBase+'/api/send',{method:'POST',headers:teHeaders,body:JSON.stringify(fresh)});assert.equal((await rr.json()).state,'uncertain');assert.equal(pub,2);assert.equal(terminalFaultCalls,1);
    rr=await fetch(teBase+'/api/send',{method:'POST',headers:teHeaders,body:JSON.stringify(fresh)});assert.equal((await rr.json()).state,'uncertain');assert.equal(pub,2);assert.equal(terminalFaultCalls,1);
  }finally{await terminal.close();}
  console.log('PASS owner local HTTP: auth/host/origin, explicit recipients, intent-before-publish, dedup across restart, read-only default, paging, dynamic guard, archive fail-closed.');
 }finally{await svc.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
