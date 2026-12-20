// muse-bridge v1 crypto: X25519 ephemeral + HKDF-SHA256 + AES-256-GCM, Ed25519 signed.
const c=require('crypto'),fs=require('fs'),path=require('path');
const ALG='X25519-ephemeral + HKDF-SHA256(info=muse-bridge-v1,salt=empty) + AES-256-GCM; Ed25519 signature over JSON.stringify of this object without sig_b64, keys in order v,alg,from,to,ephemeral_public_pem,nonce_b64,ciphertext_b64,tag_b64';
const RESERVED_NAMES=new Set(['__proto__','constructor','prototype']);
// G52: one wire-size bound for producers and receivers alike
// (parsePayload below, group.js parseSigned): a wire the receiver
// would reject as too large must never be produced.
const MAX_WIRE=1024*1024;
const MAX_MEMBERS=256; // same bound as group.js member lists
const UUID_RE=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function checkWireSize(wire){
  if(wire.length>MAX_WIRE)throw new Error('message too large');
  return wire;
}
const isObj=v=>!!v&&typeof v==='object'&&!Array.isArray(v);
// G37: judgment/binding surfaces read each field once via safeRead;
// throwing getters never echo the original error.
const safeRead=(o,k)=>{try{return{ok:true,value:o[k]}}catch{return{ok:false,value:undefined}}};
const safeIsObj=v=>{try{return isObj(v)}catch{return false}}; // revoked proxy
function checkName(n){
  if(typeof n!=='string'||RESERVED_NAMES.has(n)||!/^[A-Za-z0-9_-]{1,64}$/.test(n))
    throw new Error('invalid member name');
  return n}
function requireDir(dir){if(typeof dir!=='string'||!dir)throw new TypeError('keys dir must be a non-empty string')}
// G40: validate-and-snapshot in one pass. Each path segment is read
// exactly once and the returned snapshot is what callers must use, so
// a getter that swaps keys.peer.x25519/selfEd/selfX after validation
// (or throws) can never redirect the operation or echo its error.
function requireKeys(keys,fields){
  if(!safeIsObj(keys))throw new TypeError('keys must be an object');
  const snap={};
  for(const f of fields){
    let o=keys,v;
    for(const k of f.split('.')){
      if(!safeIsObj(o)){v=undefined;break}
      const r=safeRead(o,k);
      if(!r.ok)throw new TypeError('keys.'+f+' unreadable');
      v=r.value;o=v;
    }
    if(typeof v!=='string'||!v)throw new TypeError('keys.'+f+' must be a non-empty string');
    snap[f]=v;
  }
  return snap;
}
// Canonical base64 only: Buffer.from(s,'base64') silently ignores
// whitespace/illegal chars, accepts missing/excess padding, urlsafe
// alphabets and non-canonical trailing bits, so re-encoding must
// reproduce the input exactly. Error names the field only, never
// echoes the value. Empty string is canonical (empty plaintext).
function strictB64(s,field){
  if(typeof s!=='string'||Buffer.from(s,'base64').toString('base64')!==s)
    throw new Error('invalid '+field);
  return s;
}
// Parse keys at load: swapped/corrupt private PEMs or a malformed peer
// public-keys file otherwise fail obscurely at first encrypt/decrypt.
function loadPrivate(dir,self,kind){
  requireDir(dir);checkName(self);
  if(kind!=='x25519'&&kind!=='ed25519')throw new TypeError('key kind must be x25519 or ed25519');
  const file=path.join(dir,self+'-'+kind+'-private.pem');
  const pem=fs.readFileSync(file,'utf8');
  let key; try{key=c.createPrivateKey(pem)}catch(e){
    throw new Error(file+' is not a valid private key PEM')}
  if(key.asymmetricKeyType!==kind)
    throw new Error(file+' holds a '+key.asymmetricKeyType+' key, expected '+kind+' (files swapped?)');
  return pem;
}
function loadPeerPublic(dir,peer){
  requireDir(dir);checkName(peer);
  const file=path.join(dir,peer+'-public-keys.json');
  let pub; try{pub=JSON.parse(fs.readFileSync(file,'utf8'))}catch(e){
    throw new Error(file+' is not valid JSON')}
  if(!pub||typeof pub.x25519!=='string'||typeof pub.ed25519!=='string')
    throw new Error(peer+'-public-keys.json missing x25519/ed25519');
  if(pub.from!==undefined&&pub.from!==peer)
    throw new Error(peer+'-public-keys.json from mismatch (from field)');
  for(const kind of ['x25519','ed25519']){
    let key; try{key=c.createPublicKey(pub[kind])}catch(e){
      throw new Error(peer+'-public-keys.json '+kind+' is not a valid public key PEM')}
    if(key.asymmetricKeyType!==kind)
      throw new Error(peer+'-public-keys.json '+kind+' holds a '+key.asymmetricKeyType+' key');
  }
  return pub;
}
// Owner public key for ownerVisible project-private wraps: a swapped
// file (another person's valid keys, from != owner) must never be used
// silently. Missing file -> null (caller fails loud when needed);
// present-but-invalid -> throw.
function loadOwnerPublic(dir){
  requireDir(dir);
  const file=path.join(dir,'owner-public-keys.json');
  if(!fs.existsSync(file))return null;
  return loadPeerPublic(dir,'owner');
}
function loadKeys(dir,self,peer){
  requireDir(dir);checkName(self);checkName(peer);
  return {
    selfX:loadPrivate(dir,self,'x25519'),
    selfEd:loadPrivate(dir,self,'ed25519'),
    peer:loadPeerPublic(dir,peer),
  };
}
// Multi-peer pairwise: MB_PEERS is a comma-separated allowlist of peer
// ids (falls back to MB_PEER). Inbound messages are verified with the
// public keys of the peer named by the signed payload `from`, and
// ACK/read receipts are encrypted back to that sender. MB_PEER stays
// the default outbound target.
function peersFromEnv(env=process.env){
  // G40: non-object/revoked env and unreadable MB_PEERS/MB_PEER fail
  // closed with fixed wording; an unreadable MB_PEERS must never
  // silently downgrade to MB_PEER or the 'miumiu' default. A present
  // but non-string/empty value keeps the existing fallback chain.
  if(!safeIsObj(env))throw new TypeError('peersFromEnv env must be an object');
  const pick=v=>typeof v==='string'&&v?v:null;
  const peersR=safeRead(env,'MB_PEERS');
  if(!peersR.ok)throw new TypeError('peersFromEnv env unreadable');
  let raw=pick(peersR.value);
  if(!raw){
    const peerR=safeRead(env,'MB_PEER');
    if(!peerR.ok)throw new TypeError('peersFromEnv env unreadable');
    raw=pick(peerR.value)||'miumiu';
  }
  const peers=[...new Set(raw.split(',').map(s=>s.trim()).filter(Boolean))];
  if(!peers.length)throw new Error('MB_PEERS/MB_PEER is empty');
  peers.forEach(checkName);
  return peers;
}
function loadKeysMulti(dir,self,peers){
  requireDir(dir);checkName(self);
  if(!Array.isArray(peers)||!peers.length)
    throw new TypeError('peers must be a non-empty array');
  peers=[...new Set(peers)];
  const map={};
  for(const peer of peers){
    checkName(peer);
    map[peer]=loadPeerPublic(dir,peer);
  }
  return {
    selfX:loadPrivate(dir,self,'x25519'),
    selfEd:loadPrivate(dir,self,'ed25519'),
    peer:map[peers[0]],
    peers:map,
  };
}
// Keys view bound to one peer, for encryptText/decryptText/read receipts.
function keysForPeer(keys,peer){
  // Malformed/reserved peer: return keys unchanged, never read the
  // prototype chain (peer='__proto__' must not yield Object.prototype).
  // G37补正: getter throw is a fixed TypeError (returning keys would
  // silently route to the default peer); peers/entry snapshot once,
  // view built from known fields only, never spread all fields.
  if(typeof peer!=='string'||RESERVED_NAMES.has(peer)||
     !/^[A-Za-z0-9_-]{1,64}$/.test(peer))return keys;
  const peersR=keys&&typeof keys==='object'?safeRead(keys,'peers'):{ok:true,value:undefined};
  if(!peersR.ok)throw new TypeError('keys.peers unreadable');
  // G40: peers absent (undefined, single-peer mode) returns keys;
  // peers present but not a readable object (revoked proxy, null,
  // array, ...) fails closed instead of routing to the default peer.
  if(peersR.value===undefined)return keys;
  if(!safeIsObj(peersR.value))throw new TypeError('keys.peers must be an object');
  let own;
  try{own=Object.prototype.hasOwnProperty.call(peersR.value,peer)}
  catch{throw new TypeError('keys.peers unreadable')}
  if(own){
    const entryR=safeRead(peersR.value,peer);
    if(!entryR.ok)throw new TypeError('keys.peers entry unreadable');
    // G40: an own entry that is falsy/non-object is a broken
    // multi-peer config, never a silent fallback to the default peer.
    if(!safeIsObj(entryR.value))
      throw new TypeError('keys.peers entry must be an object');
    // G40定版②: view.peer is a snapshot of the entry's known fields,
    // each read once; later entry mutation/getter flips cannot
    // redirect the bound peer keys.
    const peerSnap={};
    for(const f of ['x25519','ed25519','from']){
      const r=safeRead(entryR.value,f);
      if(!r.ok)throw new TypeError('keys.peers entry unreadable');
      if(r.value!==undefined)peerSnap[f]=r.value;
    }
    const view={peers:peersR.value,peer:peerSnap};
    for(const f of ['selfX','selfEd']){
      const r=safeRead(keys,f);
      if(!r.ok)throw new TypeError('keys.'+f+' unreadable');
      if(r.value!==undefined)view[f]=r.value;
    }
    return view;
  }
  // G52: peers present + legal peer name + no own entry is a broken
  // multi-peer config: fail closed with fixed wording (name never
  // echoed), never silently route to the default peer. Absent
  // peers (single-peer mode, above) keeps the fallback.
  throw new Error('unknown peer');
}
// meta {id,ts}: signed inner binding to the outer envelope id and the
// message creation time. Retries keep id+text (fresh envelope ts), so
// receivers check mid===envelope id and mts freshness, not ts equality:
// a replay under a new envelope id fails, a same-id replay hits dedup.
function binding(meta){
  // G37: undefined/null = no binding; other non-object is a caller
  // bug, never silently downgrade. id/ts snapshot once.
  if(meta===undefined||meta===null)return {};
  if(!safeIsObj(meta))throw new TypeError('meta must be an object');
  const idR=safeRead(meta,'id'),tsR=safeRead(meta,'ts');
  if(!idR.ok)throw new TypeError('meta.id must be a string');
  if(!tsR.ok)throw new TypeError('meta.ts must be a string');
  // G52: a present id/ts must be valid (non-empty string /
  // parseable date string); ''/junk never silently drops the
  // binding. Only an absent field omits it.
  if(idR.value!==undefined&&
     (typeof idR.value!=='string'||!idR.value))
    throw new TypeError('meta.id must be a non-empty string');
  if(tsR.value!==undefined&&
     (typeof tsR.value!=='string'||!Number.isFinite(Date.parse(tsR.value))))
    throw new TypeError('meta.ts must be a parseable date string');
  const o={};if(idR.value)o.mid=idR.value;if(tsR.value)o.mts=tsR.value;return o}
function checkBinding(payload,opts={}){
  // Throwing contract kept (batch G12): illegal maxAgeMs throws
  // invalid (0 disables, undefined = no age check, finite
  // positive passes); now non-finite falls back to Date.now()
  // so a NaN now cannot wave a stale/future mts through.
  // G37: each opts/payload field read once; getter throw reads as
  // missing/invalid and walks the existing fixed errors, original
  // error never echoed. Unreadable requireBinding/expectId fail
  // closed (missing/mismatch), unreadable now falls back.
  if(!safeIsObj(payload))throw new TypeError('payload must be an object');
  // G40: explicit non-object opts fail closed, never downgrade to {}.
  if(!safeIsObj(opts))throw new TypeError('payload binding opts must be an object');
  const maxR=safeRead(opts,'maxAgeMs'),reqR=safeRead(opts,'requireBinding');
  const expR=safeRead(opts,'expectId'),nowR=safeRead(opts,'now');
  if(!maxR.ok||!reqR.ok||!expR.ok||!nowR.ok)
    throw new TypeError('payload binding opts unreadable');
  // G40: a present expectId must be a non-empty string; ''/null/
  // non-string never silently skip the inner-id check.
  if(expR.value!==undefined&&
     (typeof expR.value!=='string'||!expR.value))
    throw new TypeError('opts.expectId must be a non-empty string');
  const maxAgeMs=maxR.value;
  if(maxAgeMs!==undefined&&maxAgeMs!==0&&
     !(Number.isFinite(maxAgeMs)&&maxAgeMs>0))
    throw new Error('payload inner maxAgeMs invalid');
  const midR=safeRead(payload,'mid'),mtsR=safeRead(payload,'mts');
  if(!midR.ok||!mtsR.ok)
    throw new TypeError('payload binding unreadable');
  const mid=typeof midR.value==='string'?midR.value:undefined;
  const mts=mtsR.value;
  const requireBinding=reqR.value;
  if(requireBinding&&(!mid||typeof mts!=='string'||!mts))
    throw new Error('payload missing inner id/ts binding');
  if(midR.value!==undefined&&typeof midR.value!=='string')
    throw new Error('payload inner id mismatch');
  if(midR.value!==undefined&&expR.value&&mid!==expR.value)
    throw new Error('payload inner id mismatch');
  if(mts!==undefined){
    if(typeof mts!=='string')throw new Error('payload inner ts invalid');
    const ts=Date.parse(mts);if(!Number.isFinite(ts))throw new Error('payload inner ts invalid');
    const nowV=nowR.value;
    const now=Number.isFinite(nowV)?nowV:Date.now();
    if(ts-now>2*60*1000)throw new Error('payload inner ts in future');
    if(maxAgeMs>0&&now-ts>maxAgeMs)throw new Error('payload inner ts outside replay window');
  }
}
// Peer-binding tri-state (daemon status `lastPeerBinding`, mirrored
// into presence for the owner shell): null = no verified peer payload
// yet this boot (unknown, not an alarm), true = last verified payload
// was bound (mid === envelope id, mts inside the replay window) and
// decrypted, false = last verified payload was unbound / mismatched /
// expired (binding downgrade). Only a signature-verified payload may
// move the state: an unverified or bad-signature payload must never
// paint the UI green or raise a downgrade alarm, so it returns
// `current` unchanged. A verified-but-unbound/mismatched/expired
// payload is authenticated downgrade evidence and yields false even
// though the message itself is then rejected. A bound payload yields
// true only once it also decrypted (opts.decrypted): call once before
// decrypting (downgrade evidence lands, bound stays pending) and again
// after a successful decrypt; a decrypt failure simply never makes
// the second call, leaving the state untouched.
function peerBindingUpdate(current,payload,envelopeId,opts={}){
  // G37: snapshot each field once; any read/destructure/serialize
  // throw returns current unchanged (never paint green/alarm).
  if(!safeIsObj(opts))return current;
  const maxR=safeRead(opts,'maxAgeMs'),senderR=safeRead(opts,'senderEd');
  const nowR=safeRead(opts,'now'),decR=safeRead(opts,'decrypted');
  if(!maxR.ok||!senderR.ok||!nowR.ok||!decR.ok)return current;
  const maxAgeMs=maxR.value,senderEd=senderR.value;
  // Illegal maxAgeMs (checkBinding would throw): judgment surface
  // leaves state unchanged rather than painting downgrade/ok.
  if(maxAgeMs!==undefined&&maxAgeMs!==0&&
     !(Number.isFinite(maxAgeMs)&&maxAgeMs>0))return current;
  if(!safeIsObj(payload))return current;
  const sigR=safeRead(payload,'sig_b64');
  if(!sigR.ok||typeof sigR.value!=='string'||!senderEd)return current;
  const sig_b64=sigR.value;
  try{strictB64(sig_b64,'sig_b64')}catch(e){return current}
  let unsigned,_sig;
  try{({sig_b64:_sig,...unsigned}=payload)}catch{return current}
  let verified=false;
  try{verified=c.verify(null,Buffer.from(JSON.stringify(unsigned)),
    senderEd,Buffer.from(sig_b64,'base64'))}catch(e){}
  if(!verified)return current;
  // Judge only the signed spread snapshot: non-enumerable/proto
  // mid/mts are not signed content and read as unbound (G37).
  const midV=unsigned.mid,mtsV=unsigned.mts;
  const hasMid=midV!==undefined,hasMts=mtsV!==undefined;
  if(hasMid&&midV!==envelopeId)return false;
  if(hasMts){
    if(typeof mtsV!=='string')return false;
    const ts=Date.parse(mtsV);
    const now=Number.isFinite(nowR.value)?nowR.value:Date.now();
    if(!Number.isFinite(ts)||ts-now>2*60*1000)return false;
    if(maxAgeMs>0&&now-ts>maxAgeMs)return false;
  }
  if(!hasMid||!hasMts)return false;
  return decR.value?true:current;
}
function encryptText(text,keys,from,to,meta){
  if(typeof text!=='string')throw new TypeError('text must be a string');
  // G52: plaintext alone past the wire bound can never fit
  // (base64 only grows it); reject before encrypting.
  if(text.length>MAX_WIRE)throw new Error('message too large');
  const k=requireKeys(keys,['peer.x25519','selfEd']);checkName(from);checkName(to);
  const bind=binding(meta);
  const eph=c.generateKeyPairSync('x25519');
  const shared=c.diffieHellman({privateKey:eph.privateKey,publicKey:c.createPublicKey(k['peer.x25519'])});
  const key=Buffer.from(c.hkdfSync('sha256',shared,Buffer.alloc(0),'muse-bridge-v1',32));
  const nonce=c.randomBytes(12);
  const enc=c.createCipheriv('aes-256-gcm',key,nonce);
  const ct=Buffer.concat([enc.update(text),enc.final()]);
  const out={v:1,alg:ALG,from,to,...bind,ephemeral_public_pem:eph.publicKey.export({type:'spki',format:'pem'}),nonce_b64:nonce.toString('base64'),ciphertext_b64:ct.toString('base64'),tag_b64:enc.getAuthTag().toString('base64')};
  out.sig_b64=c.sign(null,Buffer.from(JSON.stringify(out)),k.selfEd).toString('base64');
  return checkWireSize('payload='+JSON.stringify(out));
}
function parsePayload(text){
  if(typeof text!=='string') throw new Error('payload must be a string');
  if(text.length>MAX_WIRE) throw new Error('payload too large');
  const i=text.indexOf('payload='); if(i<0) throw new Error('plaintext rejected: encrypted payload required');
  let payload; try{payload=JSON.parse(text.slice(i+8).trim())}catch(e){throw new Error('invalid payload JSON')}
  if(!isObj(payload)||payload.v!==1) throw new Error('unsupported payload version');
  if(payload.wraps!==undefined&&!isObj(payload.wraps))throw new Error('payload wraps invalid');
  for(const f of ['from','nonce_b64','ciphertext_b64','tag_b64','sig_b64'])
    if(typeof payload[f]!=='string'||(f!=='ciphertext_b64'&&!payload[f])) throw new Error('payload missing '+f);
  checkName(payload.from);
  for(const f of ['nonce_b64','ciphertext_b64','tag_b64','sig_b64'])
    strictB64(payload[f],f);
  if(Buffer.from(payload.nonce_b64,'base64').length!==12) throw new Error('invalid nonce length');
  if(Buffer.from(payload.tag_b64,'base64').length!==16) throw new Error('invalid tag length');
  if(Buffer.from(payload.sig_b64,'base64').length!==64) throw new Error('invalid signature length');
  return payload;
}
// G37: one opts snapshot shared by expect checks + checkBinding.
// G40: explicit non-object/revoked opts fail closed with fixed
// wording instead of silently downgrading to {} (which would drop
// expectFrom/expectTo/binding checks); omitted opts keep defaults.
function snapshotDecryptOpts(opts){
  if(!safeIsObj(opts))throw new TypeError('decrypt opts must be an object');
  const snap={};
  for(const f of ['expectFrom','expectTo','expectId','requireBinding','maxAgeMs','now']){
    const r=safeRead(opts,f);
    if(!r.ok)throw new TypeError('payload binding opts unreadable');
    snap[f]=r.value;
  }
  return snap;
}
// G40: a present expectFrom/expectTo must be a legal member name;
// ''/null/non-string/reserved never silently skip the check.
function checkExpectName(v,field){
  if(v===undefined)return;
  try{checkName(v)}catch{throw new TypeError('opts.'+field+' must be a member name')}
}
function decryptText(text,keys,opts={}){
  opts=snapshotDecryptOpts(opts);
  checkExpectName(opts.expectFrom,'expectFrom');
  checkExpectName(opts.expectTo,'expectTo');
  const k=requireKeys(keys,['peer.ed25519','selfX']);
  const payload=parsePayload(text);
  if(typeof payload.ephemeral_public_pem!=='string') throw new Error('payload missing ephemeral_public_pem');
  // Signed inner from/to must match the expected peer/self: the outer
  // envelope from is unauthenticated and spoofable (PROTOCOL §10).
  if(opts.expectFrom!==undefined&&payload.from!==opts.expectFrom) throw new Error('payload from mismatch');
  if(opts.expectTo!==undefined&&payload.to!==opts.expectTo) throw new Error('payload to mismatch');
  checkBinding(payload,opts);
  const {sig_b64,...unsigned}=payload;
  if(!c.verify(null,Buffer.from(JSON.stringify(unsigned)),k['peer.ed25519'],Buffer.from(sig_b64,'base64'))) throw new Error('signature verify failed');
  const shared=c.diffieHellman({privateKey:c.createPrivateKey(k.selfX),publicKey:c.createPublicKey(payload.ephemeral_public_pem)});
  const key=Buffer.from(c.hkdfSync('sha256',shared,Buffer.alloc(0),'muse-bridge-v1',32));
  const dec=c.createDecipheriv('aes-256-gcm',key,Buffer.from(payload.nonce_b64,'base64'));
  dec.setAuthTag(Buffer.from(payload.tag_b64,'base64'));
  return Buffer.concat([dec.update(Buffer.from(payload.ciphertext_b64,'base64')),dec.final()]).toString();
}
module.exports={ALG,MAX_WIRE,MAX_MEMBERS,UUID_RE,checkWireSize,loadKeys,loadKeysMulti,loadPeerPublic,loadOwnerPublic,loadPrivate,peersFromEnv,keysForPeer,encryptText,decryptText};
// --- owner observer / multi-recipient (v1) ---
// Random message key encrypts plaintext once; key is wrapped per recipient
// (peer + owner) with ephemeral X25519 + HKDF-SHA256. Owner joins with own
// keypair, decrypts read-only by default, can also sign/send as a member.
function wrapKey(msgKey,recipientX25519Pem){
  if(!Buffer.isBuffer(msgKey)||msgKey.length!==32)
    throw new TypeError('msgKey must be a 32-byte Buffer');
  if(typeof recipientX25519Pem!=='string'||!recipientX25519Pem)
    throw new TypeError('recipient public key must be a non-empty string');
  const eph=c.generateKeyPairSync('x25519');
  const shared=c.diffieHellman({privateKey:eph.privateKey,publicKey:c.createPublicKey(recipientX25519Pem)});
  const kek=Buffer.from(c.hkdfSync('sha256',shared,Buffer.alloc(0),'muse-bridge-v1-wrap',32));
  const nonce=c.randomBytes(12);
  const enc=c.createCipheriv('aes-256-gcm',kek,nonce);
  const ct=Buffer.concat([enc.update(msgKey),enc.final()]);
  return {ephemeral_public_pem:eph.publicKey.export({type:'spki',format:'pem'}),nonce_b64:nonce.toString('base64'),wrapped_key_b64:ct.toString('base64'),tag_b64:enc.getAuthTag().toString('base64')};
}
function unwrapKey(w,selfX25519Pem){
  if(typeof selfX25519Pem!=='string'||!selfX25519Pem)
    throw new TypeError('self private key must be a non-empty string');
  // G40: snapshot the four wrap fields once; a throwing/changing
  // getter fails with fixed wording, never the original error, and
  // validation and use see the same values.
  if(!safeIsObj(w))throw new Error('invalid key wrap');
  const snap={};
  for(const f of ['ephemeral_public_pem','nonce_b64','wrapped_key_b64','tag_b64']){
    const r=safeRead(w,f);
    if(!r.ok)throw new Error('invalid key wrap');
    snap[f]=r.value;
  }
  if(typeof snap.ephemeral_public_pem!=='string')
    throw new Error('invalid key wrap');
  for(const f of ['nonce_b64','wrapped_key_b64','tag_b64']) strictB64(snap[f],f);
  if(Buffer.from(snap.nonce_b64,'base64').length!==12) throw new Error('invalid nonce length');
  if(Buffer.from(snap.tag_b64,'base64').length!==16) throw new Error('invalid tag length');
  const shared=c.diffieHellman({privateKey:c.createPrivateKey(selfX25519Pem),publicKey:c.createPublicKey(snap.ephemeral_public_pem)});
  const kek=Buffer.from(c.hkdfSync('sha256',shared,Buffer.alloc(0),'muse-bridge-v1-wrap',32));
  const dec=c.createDecipheriv('aes-256-gcm',kek,Buffer.from(snap.nonce_b64,'base64'));
  dec.setAuthTag(Buffer.from(snap.tag_b64,'base64'));
  return Buffer.concat([dec.update(Buffer.from(snap.wrapped_key_b64,'base64')),dec.final()]);
}
function encryptForRecipients(text,keys,from,recipients,meta){ // recipients: {name:x25519Pem}
  if(typeof text!=='string')throw new TypeError('text must be a string');
  if(text.length>MAX_WIRE)throw new Error('message too large');
  const k=requireKeys(keys,['selfEd']);checkName(from);
  // G40: one entries snapshot for validation and wraps. A second
  // enumeration could add an unvalidated recipient or redirect a
  // validated name to another key; a throwing getter/ownKeys trap
  // fails with fixed wording, never the original error.
  if(!safeIsObj(recipients))
    throw new TypeError('recipients must be a non-empty object');
  let entries;
  try{entries=Object.entries(recipients)}
  catch{throw new TypeError('recipients unreadable')}
  if(!entries.length)
    throw new TypeError('recipients must be a non-empty object');
  // G52: recipient count capped like group member lists, checked
  // on the snapshot before any wrap work.
  if(entries.length>MAX_MEMBERS)
    throw new Error('recipient list exceeds '+MAX_MEMBERS);
  for(const [name,pem] of entries){
    checkName(name);
    if(typeof pem!=='string'||!pem)
      throw new TypeError('recipient public key must be a non-empty string');
  }
  const bind=binding(meta);
  const msgKey=c.randomBytes(32),nonce=c.randomBytes(12);
  const enc=c.createCipheriv('aes-256-gcm',msgKey,nonce);
  const ct=Buffer.concat([enc.update(text),enc.final()]);
  const wraps={}; for(const [name,pem] of entries) wraps[name]=wrapKey(msgKey,pem);
  const out={v:1,alg:'multi-recipient AES-256-GCM + X25519 key wrap; Ed25519 signature',from,...bind,nonce_b64:nonce.toString('base64'),ciphertext_b64:ct.toString('base64'),tag_b64:enc.getAuthTag().toString('base64'),wraps};
  out.sig_b64=c.sign(null,Buffer.from(JSON.stringify(out)),k.selfEd).toString('base64');
  return checkWireSize('payload='+JSON.stringify(out));
}
function decryptAsRecipient(text,keys,selfName,senderEd25519Pem,opts={}){
  opts=snapshotDecryptOpts(opts);
  checkExpectName(opts.expectFrom,'expectFrom');
  checkExpectName(opts.expectTo,'expectTo');
  const k=requireKeys(keys,['selfX']);
  if(typeof senderEd25519Pem!=='string'||!senderEd25519Pem)
    throw new TypeError('sender public key must be a non-empty string');
  checkName(selfName);
  // G40: no single signed `to` here, so a present expectTo must name
  // this recipient exactly; anything else is a fixed mismatch, never
  // silently ignored.
  if(opts.expectTo!==undefined&&opts.expectTo!==selfName)
    throw new TypeError('opts.expectTo mismatch');
  const payload=parsePayload(text);
  if(opts.expectFrom!==undefined&&payload.from!==opts.expectFrom) throw new Error('payload from mismatch');
  checkBinding(payload,opts);
  if(!payload.wraps||!payload.wraps[selfName]) throw new Error('not a recipient: '+selfName);
  const {sig_b64,...unsigned}=payload;
  if(!c.verify(null,Buffer.from(JSON.stringify(unsigned)),senderEd25519Pem,Buffer.from(sig_b64,'base64'))) throw new Error('signature verify failed');
  const msgKey=unwrapKey(payload.wraps[selfName],k.selfX);
  const dec=c.createDecipheriv('aes-256-gcm',msgKey,Buffer.from(payload.nonce_b64,'base64'));
  dec.setAuthTag(Buffer.from(payload.tag_b64,'base64'));
  return Buffer.concat([dec.update(Buffer.from(payload.ciphertext_b64,'base64')),dec.final()]).toString();
}
module.exports.encryptForRecipients=encryptForRecipients;
module.exports.decryptAsRecipient=decryptAsRecipient;
// Shared building blocks for group-key distribution (client/group.js, PROTOCOL §8).
module.exports.wrapKey=wrapKey;
module.exports.unwrapKey=unwrapKey;
module.exports.parsePayload=parsePayload;
module.exports.checkName=checkName;
module.exports.strictB64=strictB64;
module.exports.checkBinding=checkBinding;
module.exports.peerBindingUpdate=peerBindingUpdate;
