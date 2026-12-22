'use strict';
// Local Owner history only. No MQTT, no web routes, no access to Owner cryptographic keys.
const fs = require('node:fs');
const path = require('node:path');
const c = require('node:crypto');

const FORMAT=1, INITIAL='0'.repeat(64), MAX_FILE_BYTES=64*1024*1024;
const MAX_RECORDS=100000, MAX_BODY_BYTES=64*1024, MAX_PAGE=200;
const HARD_FILE_BYTES=128*1024*1024,HARD_RECORDS=250000;
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const member=/^[A-Za-z0-9_-]{1,64}$/;
const identifier=/^[A-Za-z0-9_.:-]{1,128}$/;
const enums={
  system:new Set(['group-key','group-key-stale','visibility-change','join-request','join-decision','other-control']),
  placeholder:new Set(['not-for-owner','unknown-sender','plaintext-unsigned','group-unconfigured','decrypt-or-verify-failed','unknown-epoch','malformed-envelope','oversize','invalid-receipt']),
  gap:new Set(['connecting','connected','disconnected','transport-error','subscribe-failed','inbound-overflow']),
  outbound:new Set(['intent','broker_accepted','uncertain'])
};
const base=['kind','observedAt','room'];
const shapes={
  msg:[...base,'from','mid','ts','body'],
  ack:[...base,'from','mid','ts','ackFor'],
  read:[...base,'from','mid','ts','ackFor'],
  system:[...base,'from','mid','ts','eventType','detail','epoch','recipients'],
  placeholder:[...base,'category'],
  gap:[...base,'category'],
  outbound:[...base,'from','mid','ts','body','recipients','requestId','state']
};
function error(message){return new Error('Owner history: '+message);}
function requireCondition(x,message){if(!x)throw error(message);}
function exactFields(obj,fields){
  requireCondition(obj && typeof obj==='object' && !Array.isArray(obj),'invalid object');
  requireCondition(Object.keys(obj).every(k=>fields.includes(k)),'unexpected field');
}
function str(x,pattern){return typeof x==='string'&&pattern.test(x);}
function stamp(x){return typeof x==='string'&&x.length<=40&&Number.isFinite(Date.parse(x));}
function body(x, nonempty=false){return typeof x==='string'&&(!nonempty||x.trim())&&Buffer.byteLength(x,'utf8')<=MAX_BODY_BYTES;}
function normalize(event){
  requireCondition(event && Object.hasOwn(shapes,event.kind),'invalid event kind');
  exactFields(event,shapes[event.kind]);
  requireCondition(str(event.room,identifier)&&stamp(event.observedAt),'invalid room or observation time');
  const e={kind:event.kind,observedAt:event.observedAt,room:event.room};
  function optional(k,check){if(event[k]!==undefined&&event[k]!==null){requireCondition(check(event[k]),'invalid '+k);e[k]=event[k];}}
  function required(k,check){optional(k,check);requireCondition(Object.hasOwn(e,k),'missing '+k);}
  function members(x){return Array.isArray(x)&&x.length>0&&x.length<=256&&x.every(n=>str(n,member))&&new Set(x).size===x.length;}
  if(['msg','ack','read'].includes(e.kind)){
    required('from',x=>str(x,member));optional('mid',x=>str(x,uuid));optional('ts',stamp);
    if(e.kind==='msg')required('body',x=>body(x));
    else required('ackFor',x=>str(x,uuid));
  }else if(e.kind==='system'){
    required('eventType',x=>enums.system.has(x));optional('from',x=>str(x,member));optional('mid',x=>str(x,uuid));optional('ts',stamp);
    optional('detail',x=>['visibility-on','visibility-off','visibility-unknown'].includes(x));
    optional('epoch',x=>Number.isSafeInteger(x)&&x>=0);
    if(event.recipients!==undefined){required('recipients',members);e.recipients=[...e.recipients];}
  }else if(e.kind==='placeholder'||e.kind==='gap'){
    required('category',x=>enums[e.kind].has(x));
  }else{
    required('requestId',x=>str(x,uuid));
    required('state',x=>enums.outbound.has(x));
    if(e.state==='intent'){
      required('from',x=>str(x,member));required('body',x=>body(x,true));required('recipients',members);e.recipients=[...e.recipients];
      optional('mid',x=>str(x,uuid));optional('ts',stamp);
    }else{
      requireCondition(!Object.hasOwn(event,'body')&&!Object.hasOwn(event,'recipients'),'outbound status must not duplicate content');
      optional('from',x=>str(x,member));optional('mid',x=>str(x,uuid));optional('ts',stamp);
    }
  }
  return e;
}
function indexKey(e){
  // Verified legacy observations without a usable authenticated UUID keep independent sequence rows.
  if(['msg','ack','read'].includes(e.kind)&&e.mid)return JSON.stringify([e.room,e.from,e.kind,e.mid.toLowerCase()]);
  if(e.kind==='outbound')return JSON.stringify([e.room,e.requestId.toLowerCase(),e.state]);
  return null;
}
function isSameEvent(a,b){
  // A redelivery has a new observation clock, but all authenticated/normalized fields must agree.
  const canonical=e=>JSON.stringify(Object.fromEntries(Object.entries(e).filter(([k])=>k!=='seq'&&k!=='observedAt').map(([k,v])=>[k,['mid','ackFor','requestId'].includes(k)&&uuid.test(v)?v.toLowerCase():v])));
  return canonical(a)===canonical(b);
}
function privatePath(p,kind){
  const s=fs.lstatSync(p);requireCondition(kind==='dir'?s.isDirectory():s.isFile(),'invalid '+kind+' path');
  if(process.platform!=='win32')requireCondition(!(s.mode&0o077),'unsafe '+kind+' permissions');
  return s;
}
function fsyncDir(dir){
  if(process.platform==='win32')return; // directory fsync not supported by ordinary Windows Node file handles
  const fd=fs.openSync(dir,'r');try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
function createFile(p,data){
  const fd=fs.openSync(p,'wx',0o600);try{fs.writeFileSync(fd,data);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
const digest=x=>c.createHash('sha256').update(x).digest('hex');
function seal(key,seq,prev,event){
  const nonce=c.randomBytes(12), cipher=c.createCipheriv('aes-256-gcm',key,nonce);
  cipher.setAAD(Buffer.from(JSON.stringify([FORMAT,seq,prev])));
  const ciphertext=Buffer.concat([cipher.update(JSON.stringify(event),'utf8'),cipher.final()]);
  return JSON.stringify({v:FORMAT,seq,prev,nonce:nonce.toString('base64'),ciphertext:ciphertext.toString('base64'),tag:cipher.getAuthTag().toString('base64')});
}
function b64(s,length){
  requireCondition(typeof s==='string'&&s.length>0,'bad encoding');
  const x=Buffer.from(s,'base64');requireCondition(x.toString('base64')===s&&(length===undefined||x.length===length),'bad encoding');return x;
}
function openLine(key,line,seq,prev){
  const o=JSON.parse(line);exactFields(o,['v','seq','prev','nonce','ciphertext','tag']);
  requireCondition(o.v===FORMAT&&o.seq===seq&&o.prev===prev,'invalid chain');
  const decipher=c.createDecipheriv('aes-256-gcm',key,b64(o.nonce,12));
  decipher.setAAD(Buffer.from(JSON.stringify([FORMAT,seq,prev])));decipher.setAuthTag(b64(o.tag,16));
  const text=Buffer.concat([decipher.update(b64(o.ciphertext)),decipher.final()]).toString('utf8');
  return normalize(JSON.parse(text));
}
function anchorKey(key){return c.createHmac('sha256',key).update('muse-owner-history/v1/head-key').digest();}
function headText(key,seq,hash){
  const msg=JSON.stringify([FORMAT,seq,hash]);
  return JSON.stringify({v:FORMAT,seq,hash,mac:c.createHmac('sha256',anchorKey(key)).update(msg).digest('hex')})+'\n';
}
function readHead(key,p){
  privatePath(p,'file');requireCondition(fs.statSync(p).size<1024,'invalid head file');
  const o=JSON.parse(fs.readFileSync(p,'utf8'));exactFields(o,['v','seq','hash','mac']);
  requireCondition(o.v===FORMAT&&Number.isSafeInteger(o.seq)&&o.seq>=0&&str(o.hash,/^[a-f0-9]{64}$/)&&str(o.mac,/^[a-f0-9]{64}$/),'invalid head');
  const expect=JSON.parse(headText(key,o.seq,o.hash));requireCondition(c.timingSafeEqual(Buffer.from(expect.mac,'hex'),Buffer.from(o.mac,'hex')),'head authentication failed');return o;
}
function updateHead(dir,p,key,seq,hash){
  const tmp=path.join(dir,'.head-'+c.randomUUID()+'.tmp');
  try{createFile(tmp,headText(key,seq,hash));fs.renameSync(tmp,p);fsyncDir(dir);}
  finally{if(fs.existsSync(tmp))fs.unlinkSync(tmp);}
}
function openHistory({dir,key:provided,maxFileBytes=MAX_FILE_BYTES,maxRecords=MAX_RECORDS}={}){
  requireCondition(Number.isSafeInteger(maxFileBytes)&&maxFileBytes>=1024&&maxFileBytes<=HARD_FILE_BYTES&&Number.isSafeInteger(maxRecords)&&maxRecords>=1&&maxRecords<=HARD_RECORDS,'invalid capacity configuration');
  requireCondition(typeof dir==='string'&&path.isAbsolute(dir),'absolute history directory required');
  if(!fs.existsSync(dir)){fs.mkdirSync(dir,{mode:0o700});}
  privatePath(dir,'dir');
  const p=n=>path.join(dir,n);
  const data=p('history.jsonl'), head=p('history.head'), secret=p('history.key'), lock=p('history.lock');
  let lockFd, fd, key, closed=false, poisoned=false;
  try{
    lockFd=fs.openSync(lock,'wx',0o600); // manual recovery only, never auto-delete stale locks
    const existing=fs.existsSync(data)||fs.existsSync(head)||fs.existsSync(secret);
    if(provided!==undefined){
      requireCondition(Buffer.isBuffer(provided)&&provided.length===32,'injected key must be 32 bytes');
      key=Buffer.from(provided);
      if(fs.existsSync(secret)){privatePath(secret,'file');const stored=fs.readFileSync(secret);const match=stored.length===32&&c.timingSafeEqual(stored,key);stored.fill(0);requireCondition(match,'injected key differs from stored key');}
    }else if(fs.existsSync(secret)){
      requireCondition(privatePath(secret,'file').size===32,'invalid stored key');
      key=fs.readFileSync(secret);
    }else{
      requireCondition(!existing,'key missing for existing history');
      key=c.randomBytes(32);createFile(secret,key);fsyncDir(dir);
    }
    if(existing){requireCondition(fs.existsSync(data)&&fs.existsSync(head),'incomplete history; manual recovery required');}
    else{createFile(data,'');createFile(head,headText(key,0,INITIAL));fsyncDir(dir);}
    const dataStat=privatePath(data,'file');
    requireCondition(dataStat.size<=maxFileBytes,'history exceeds configured file limit');
    const anchor=readHead(key,head), raw=fs.readFileSync(data,'utf8');
    requireCondition(!raw||raw.endsWith('\n'),'incomplete record; manual recovery required');
    const lines=raw?raw.slice(0,-1).split('\n'):[];
    requireCondition(lines.length<=maxRecords,'history exceeds configured record limit');
    const events=[], indices=new Map(), outbound=new Map(), hashes=[INITIAL];
    let hash=INITIAL, bytes=dataStat.size;
    function checkTransition(event){
      if(event.kind!=='outbound')return;
      const previous=outbound.get(event.requestId.toLowerCase())||[];
      if(event.state==='intent')requireCondition(previous.length===0,'outbound request identity conflict');
      else{
        const intent=previous[0];
        requireCondition(previous.length===1&&intent.state==='intent'&&intent.room===event.room,'invalid outbound state transition');
        requireCondition(!intent.mid||event.mid&&intent.mid.toLowerCase()===event.mid.toLowerCase(),'terminal message id differs from intent');
        requireCondition(!event.from||intent.from===event.from,'terminal actor differs from intent');
      }
    }
    function register(event,seq){
      checkTransition(event);
      const record={seq,...event}, k=indexKey(event);
      if(k){requireCondition(!indices.has(k),'duplicate persisted verified identity');indices.set(k,record);}
      events.push(record);
      if(event.kind==='outbound'){const id=event.requestId.toLowerCase();const list=outbound.get(id)||[];list.push(record);outbound.set(id,list);}
    }
    for(let i=0;i<lines.length;i++){
      const seq=i+1, event=openLine(key,lines[i],seq,hash);
      hash=digest(lines[i]);hashes.push(hash);register(event,seq);
    }
    requireCondition(anchor.seq<=events.length&&hashes[anchor.seq]===anchor.hash,'committed history truncated or modified');
    if(anchor.seq<events.length){updateHead(dir,head,key,events.length,hash);} // authenticated durable suffix after write/anchor crash
    fd=fs.openSync(data,'a');
    function ensure(){requireCondition(!closed&&!poisoned,'store closed or write outcome uncertain; reopen after review');}
    function append(input){
      ensure();const event=normalize(input), k=indexKey(event);
      const prior=k&&indices.get(k);
      if(prior){requireCondition(isSameEvent(prior,event),'verified identity conflict');return {seq:prior.seq,duplicate:true};}
      checkTransition(event);
      requireCondition(events.length<maxRecords,'record limit reached; no silent pruning');
      const seq=events.length+1,line=seal(key,seq,hash,event), buffer=Buffer.from(line+'\n');
      requireCondition(bytes+buffer.length<=maxFileBytes,'file limit reached; no silent pruning');
      try{
        // Synchronous exclusive writer; complete write + fsync before commit marker, then in-memory registration.
        let pos=0;while(pos<buffer.length){const n=fs.writeSync(fd,buffer,pos,buffer.length-pos);requireCondition(n>0,'short write');pos+=n;}
        fs.fsyncSync(fd);const nextHash=digest(line);updateHead(dir,head,key,seq,nextHash);
        hash=nextHash;bytes+=buffer.length;register(event,seq);
        return {seq,duplicate:false};
      }catch(err){poisoned=true;throw error('durable append outcome uncertain; reopen after review');}
    }
    const clone=x=>JSON.parse(JSON.stringify(x));
    function page({after,before,limit=200}={}){
      ensure();requireCondition((after===undefined||Number.isSafeInteger(after)&&after>=0)&&(before===undefined||Number.isSafeInteger(before)&&before>=1)&&!(after!==undefined&&before!==undefined)&&Number.isSafeInteger(limit)&&limit>=1&&limit<=MAX_PAGE,'invalid history cursor or limit');
      let start,end;
      if(after!==undefined){start=Math.min(after,events.length);end=Math.min(start+limit,events.length);}
      else{end=before===undefined?events.length:Math.min(before-1,events.length);start=Math.max(0,end-limit);}
      return {events:clone(events.slice(start,end)),nextAfter:end,firstSeq:start===end?null:start+1,hasMore:end<events.length,hasOlder:start>0};
    }
    function getOutbound(requestId){ensure();requireCondition(str(requestId,uuid),'invalid outbound request id');return clone(outbound.get(requestId.toLowerCase())||[]);}
    function close(){
      if(closed)return;closed=true;
      try{if(fd!==undefined)fs.closeSync(fd);}finally{key.fill(0);try{fs.closeSync(lockFd);}finally{fs.unlinkSync(lock);fsyncDir(dir);}}
    }
    return {append,page,getOutbound,close};
  }catch(err){
    if(fd!==undefined)fs.closeSync(fd);
    if(key)key.fill(0);
    if(lockFd!==undefined){fs.closeSync(lockFd);fs.unlinkSync(lock);}
    // Do not echo raw filesystem paths, input, decrypt failure details or secrets.
    throw error('cannot open history; check lock, permissions, key, and integrity; no reset performed');
  }
}
module.exports={openHistory};
