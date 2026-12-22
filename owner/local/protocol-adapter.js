'use strict';
const path = require('node:path');
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NAME = /^[a-zA-Z0-9_-]{1,64}$/;
const MAX_WIRE = 1024 * 1024, MAX_BODY = 64 * 1024;
const idOf = x => typeof x === 'string' && UUID.test(x) ? x.toLowerCase() : null;
const iso = x => typeof x === 'string' && Number.isFinite(Date.parse(x)) ? new Date(x).toISOString() : null;
const GAPS = new Set(['connecting','connected','disconnected','transport-error','subscribe-failed','inbound-overflow']);
function createOwnerProtocolAdapter({config, repoRoot=path.resolve(__dirname,'../..'), modules={}, publish, now=()=>new Date()}={}) {
  if (!config || typeof config.ownerName !== 'string' || !NAME.test(config.ownerName) || typeof config.keysDir !== 'string') throw Error('invalid owner config');
  const cfg = {...config};
  const owner = modules.owner || require(path.join(repoRoot,'owner/owner.js'));
  const clientOwner = modules.clientOwner || require(path.join(repoRoot,'client/owner.js'));
  const crypto = modules.crypto || require(path.join(repoRoot,'client/crypto.js'));
  const envTools = modules.envelope || require(path.join(repoRoot,'client/envelope.js'));
  const presence = modules.presence || require(path.join(repoRoot,'client/presence.js'));
  const Dedup = modules.Dedup || require(path.join(repoRoot,'client/reliability.js')).Dedup;
  owner.requireBrokerAndTopic(cfg);
  const room = cfg.room || cfg.logicalRoom;
  if (typeof room !== 'string' || !NAME.test(room)) throw Error('explicit stable logical room required');
  const keys = owner.loadOwnerKeys(cfg.keysDir,cfg.ownerName);
  const roster = owner.loadMembers(cfg.keysDir);
  // Existing watch trusts locally installed public keys for pairwise/multi;
  // configured group membership is enforced by groupwire itself.
  const allowed = cfg.members ? new Set(cfg.members.split(',').map(x=>x.trim()).filter(Boolean)) : null;
  const group = owner.openOwnerGroup(cfg,roster);
  const selected = () => {
    // Room UI sending is fail-closed until a verified epoch exists.
    // Retain pairwise observation's historical full trusted-key roster.
    const active=cfg.room ? (group?.ctx?.ring?.currentEpoch>0 && Array.isArray(group.ctx.ring.members) ? new Set(group.ctx.ring.members) : new Set()) : null;
    return [...roster.keys()].filter(x=>NAME.test(x) && x!==cfg.ownerName && (!allowed||allowed.has(x)) && (!active||active.has(x))).sort();
  };
  const ctx = {ownerName:cfg.ownerName,ownerKeys:keys,members:roster,group};
  const gate = owner.createDedupGate(new Dedup());
  const timestamp = () => new Date(now()).toISOString();
  const base = () => ({observedAt:timestamp(),room});
  const placeholder = category => ({...base(),kind:'placeholder',category});
  const gap = category => {if(!GAPS.has(category))throw Error('invalid gap');return {...base(),kind:'gap',category};};
  const tracker = new presence.PresenceTracker();
  let live = false;
  const members = () => selected().map(id => {
    const s = live ? tracker.evaluate(id,Date.parse(timestamp())) : null;
    const status = s?.presence || 'unknown';
    return {id,status,presence:status,lastSeen:s?.lastSeen || null,presenceVerified:!!s?.lastSeen,suspect:!!s?.suspect,degraded:!!s?.degraded};
  });
  function observe(raw) {
    if (typeof raw !== 'string' && !Buffer.isBuffer(raw)) return placeholder('malformed-envelope');
    if (Buffer.byteLength(raw)>MAX_WIRE) return placeholder('oversize');
    let env; try {env=owner.parseEnvelope(raw.toString());} catch{return placeholder('malformed-envelope');}
    if (!env) return placeholder('malformed-envelope');
    let cls,r,plain; try {
      cls=owner.classifyPayload(env.text);
      const p=cls.payload;
      const hasMid = p && p.mid !== undefined;
      if (hasMid && (!env.id || p.mid !== env.id)) return placeholder('decrypt-or-verify-failed');
      const opts = {expectFrom:env.from,expectTo:cfg.ownerName,requireBinding:envTools.requireBindingFromEnv() /* default true; explicit MB_REQUIRE_INNER_BINDING=0 opts out */,maxAgeMs:envTools.innerMaxAgeFromEnv(),now:Date.parse(timestamp()),...(env.id?{expectId:env.id}:{})};
      const cryptoForObservation={
        decryptAsRecipient(text,k,name,ed){plain=crypto.decryptAsRecipient(text,k,name,ed,opts);return plain;},
        decryptText(text,k){plain=crypto.decryptText(text,k,opts);return plain;}
      };
      const decrypt=e=>owner.decryptForOwner(e,ctx,cryptoForObservation);
      // Old signed unbound payloads remain readable, but their unsigned
      // outer id cannot consume the dedup slot or enter persistent history.
      r=hasMid ? gate.process(env,decrypt) : decrypt(env);
    } catch{return placeholder('decrypt-or-verify-failed');}
    if (!r) return null;
    if (r.status==='group-key'||r.status==='group-key-stale'||r.status==='ok') {
      const out=base(), p=cls.payload;
      if (NAME.test(r.from||'')) out.from=r.from;
      const mid=idOf(p?.mid); if(mid && p.mid===env.id) out.mid=mid;
      const ts=iso(cls.kind==='group-key'?p?.ts:p?.mts); if(ts) out.ts=ts;
      if (r.status!=='ok') {
        out.kind='system';out.eventType=r.status;
        if(Number.isSafeInteger(r.epoch)&&r.epoch>0)out.epoch=r.epoch;
        if(r.status==='group-key'&&Array.isArray(r.members)&&r.members.length>0&&r.members.length<=256&&r.members.every(n=>typeof n==='string'&&NAME.test(n))&&new Set(r.members).size===r.members.length)out.recipients=[...r.members];
        return out;
      }
      const x=r.inner;
      if (!x||typeof x.type!=='string') return placeholder('decrypt-or-verify-failed');
      if (x.type==='msg') {if(typeof x.body!=='string')return placeholder('decrypt-or-verify-failed');if(Buffer.byteLength(x.body)>MAX_BODY)return placeholder('oversize');return {...out,kind:'msg',body:x.body};}
      if (x.type==='ack'||x.type==='read') {
        const ackFor=idOf(x.type==='ack'?x.ackId:x.readId);
        if (!ackFor) return placeholder('invalid-receipt');
        // groupwire checks receipt membership, inner actor and freshness.
        if (cls.kind==='multi'||cls.kind==='pairwise') {
          let inner;try{inner=JSON.parse(plain);}catch{return placeholder('invalid-receipt');}
          if(inner.from!==env.from||!envTools.ackTsFresh(inner.ts,{maxAgeMs:envTools.maxAgeFromEnv(),now:Date.parse(timestamp())}))return placeholder('invalid-receipt');
        }
        return {...out,kind:x.type,ackFor};
      }
      out.kind='system';out.eventType=['visibility-change','join-request','join-decision'].includes(x.type)?x.type:'other-control';
      if(x.type==='visibility-change')out.detail=x.ownerVisible===true?'visibility-on':x.ownerVisible===false?'visibility-off':'visibility-unknown';
      return out;
    }
    const category=({plaintext:'plaintext-unsigned','not-for-owner':'not-for-owner','unknown-sender':'unknown-sender','group-unconfigured':'group-unconfigured','group-unknown-epoch':'unknown-epoch'})[r.status]||'decrypt-or-verify-failed';
    return placeholder(category);
  }
  function connect(reconnectPeriod) {
    const mqtt=modules.mqtt||require('mqtt');
    const opts={clean:true,connectTimeout:15000,reconnectPeriod};
    const proxy=process.env.HTTPS_PROXY||process.env.https_proxy;
    if(proxy){const H=modules.HttpsProxyAgent||require('https-proxy-agent').HttpsProxyAgent;opts.wsOptions={agent:new H(proxy)};}
    return mqtt.connect(cfg.broker,opts);
  }
  function startWatch(onEvent) {
    if(typeof onEvent!=='function')throw TypeError('onEvent required');
    let closed=false,closing=false,client,chain=Promise.resolve(),pending=0,bytes=0,overflow=false;
    let currentEpoch=-1;const presenceTopics=new Map();
    const emit=e=>{if(!closed&&e)return onEvent(e);};
    const fail=()=>{closed=true;live=false;client?.end(true);};
    const enqueue=(task,size=0)=>{
      if(closed||closing)return;
      if(pending>=128||bytes+size>8*1024*1024){
        if(!overflow){overflow=true;chain=chain.then(()=>emit(gap('inbound-overflow'))).catch(fail).finally(()=>{overflow=false;});}
        return;
      }
      pending++;bytes+=size;chain=chain.then(task).catch(fail).finally(()=>{pending--;bytes-=size;});
    };
    function refreshPresence(force=false) {
      if(closed||closing||!live)return;
      const epoch=group?.ctx?.ring?.currentEpoch || 0;
      if(!force && currentEpoch===epoch)return;
      const old=[...presenceTopics.keys()];currentEpoch=epoch;presenceTopics.clear();
      for(const id of selected())for(const e of epoch>1?[epoch,epoch-1]:[epoch]) {
        const topic=presence.presenceTopic(cfg.topic,cfg.room||null,e,id);
        presenceTopics.set(topic,{id,epoch:e});
      }
      const obsolete=old.filter(t=>!presenceTopics.has(t));if(obsolete.length&&client.unsubscribe)client.unsubscribe(obsolete);
      const topics=[...presenceTopics.keys()];if(topics.length)client.subscribe(topics,{qos:1},err=>{if(err)enqueue(()=>emit(gap('subscribe-failed')));});
    }
    client=connect(1000);enqueue(()=>emit(gap('connecting')));
    client.on('connect',()=>client.subscribe(cfg.topic,{qos:1},err=>{
      if(closed||closing)return;
      live=!err;enqueue(()=>emit(gap(err?'subscribe-failed':'connected')));
      if(!err)refreshPresence(true);
    }));
    client.on('message',(topic,raw)=>{
      if(!Buffer.isBuffer(raw))return;
      if(topic===cfg.topic)enqueue(async()=>{await emit(observe(raw));refreshPresence();},raw.length);
      else if(presenceTopics.has(topic))enqueue(()=>{
        try{
          const entry=presenceTopics.get(topic);if(!entry)return;
          const p=presence.parsePresence(raw.toString(),roster.get(entry.id).ed25519,{expectFrom:entry.id,room:cfg.room||null,now:Date.parse(timestamp())});
          if(p.epoch===entry.epoch)tracker.apply(p,Date.parse(timestamp()));
        }catch{/* unsigned, wrong room/epoch/time: no state change */}
      },raw.length);
    });
    const disconnected=()=>{live=false;enqueue(()=>emit(gap('disconnected')));};
    client.on('offline',disconnected);client.on('close',disconnected);
    client.on('error',()=>{live=false;enqueue(()=>emit(gap('transport-error')));});
    return {close(){if(closed||closing)return;closing=true;live=false;client.end(true);chain=chain.then(()=>emit(gap('disconnected'))).catch(fail).finally(()=>{closed=true;});},idle(){return chain;}};
  }
  const issued=new WeakSet(),used=new WeakSet();
  function prepareSend({body,recipients}={}) {
    if(typeof body!=='string'||!body.trim()||Buffer.byteLength(body)>MAX_BODY)throw Error('invalid message body');
    if(!Array.isArray(recipients)||!recipients.length||recipients.length>256||recipients.some(x=>typeof x!=='string'))throw Error('explicit recipients required');
    const names=[...new Set(recipients)],known=new Set(selected());
    if(names.length!==recipients.length||names.some(x=>!known.has(x)))throw Error('invalid or duplicate recipient');
    // Existing client/owner.js includes Owner in wraps and binds id/mts.
    const envelope=clientOwner.sendMessage(JSON.stringify({type:'msg',body}),{name:cfg.ownerName,keysDir:cfg.keysDir,recipients:names,allowSend:true});
    if(!idOf(envelope?.id)||!iso(envelope.ts)||envelope.from!==cfg.ownerName||typeof envelope.text!=='string'||Buffer.byteLength(JSON.stringify(envelope))>MAX_WIRE)throw Error('invalid prepared envelope');
    const p=Object.freeze({id:envelope.id,ts:envelope.ts,recipients:Object.freeze(names),envelope:Object.freeze({...envelope})});
    issued.add(p);return p;
  }
  // Existing publishMessage can process.exit via resolveBrokerOrExit.
  // Use the same MQTT QoS1 operation with no automatic send reconnect.
  function publishOnce(envelope) {
    return new Promise((resolve,reject)=>{
      let client,done=false,timer;
      const finish=err=>{if(done)return;done=true;clearTimeout(timer);try{client?.end(true);}catch{};if(err)reject(Error('publish outcome uncertain'));else resolve();};
      timer=setTimeout(()=>finish(true),20000);
      try{client=connect(0);client.once('connect',()=>client.publish(cfg.topic,JSON.stringify(envelope),{qos:1},err=>finish(!!err)));client.on('error',()=>finish(true));client.on('close',()=>finish(true));}catch{finish(true);}
    });
  }
  async function publishPrepared(p) {
    if(!issued.has(p)||used.has(p))throw Error('prepared envelope must be used at most once');
    used.add(p);try{await(publish||publishOnce)(p.envelope);return {id:p.id,state:'broker_accepted'};}catch{return {id:p.id,state:'uncertain'};}
  }
  return {ownerName:cfg.ownerName,room,members,observe,connectionEvent:gap,startWatch,prepareSend,publishPrepared};
}
module.exports={createOwnerProtocolAdapter};
