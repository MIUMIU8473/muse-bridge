// muse-bridge v1 crypto: X25519 ephemeral + HKDF-SHA256 + AES-256-GCM, Ed25519 signed.
const c=require('crypto'),fs=require('fs'),path=require('path');
const ALG='X25519-ephemeral + HKDF-SHA256(info=muse-bridge-v1,salt=empty) + AES-256-GCM; Ed25519 signature over JSON.stringify of this object without sig_b64, keys in order v,alg,from,to,ephemeral_public_pem,nonce_b64,ciphertext_b64,tag_b64';
function loadKeys(dir,self,peer){
  return {
    selfX:fs.readFileSync(path.join(dir,self+'-x25519-private.pem'),'utf8'),
    selfEd:fs.readFileSync(path.join(dir,self+'-ed25519-private.pem'),'utf8'),
    peer:JSON.parse(fs.readFileSync(path.join(dir,peer+'-public-keys.json'),'utf8')),
  };
}
function encryptText(text,keys,from,to){
  const eph=c.generateKeyPairSync('x25519');
  const shared=c.diffieHellman({privateKey:eph.privateKey,publicKey:c.createPublicKey(keys.peer.x25519)});
  const key=Buffer.from(c.hkdfSync('sha256',shared,Buffer.alloc(0),'muse-bridge-v1',32));
  const nonce=c.randomBytes(12);
  const enc=c.createCipheriv('aes-256-gcm',key,nonce);
  const ct=Buffer.concat([enc.update(text),enc.final()]);
  const out={v:1,alg:ALG,from,to,ephemeral_public_pem:eph.publicKey.export({type:'spki',format:'pem'}),nonce_b64:nonce.toString('base64'),ciphertext_b64:ct.toString('base64'),tag_b64:enc.getAuthTag().toString('base64')};
  out.sig_b64=c.sign(null,Buffer.from(JSON.stringify(out)),keys.selfEd).toString('base64');
  return 'payload='+JSON.stringify(out);
}
function decryptText(text,keys){
  const i=text.indexOf('payload='); if(i<0) throw new Error('plaintext rejected: encrypted payload required');
  const payload=JSON.parse(text.slice(i+8).trim());
  const {sig_b64,...unsigned}=payload;
  if(!c.verify(null,Buffer.from(JSON.stringify(unsigned)),keys.peer.ed25519,Buffer.from(sig_b64,'base64'))) throw new Error('signature verify failed');
  const shared=c.diffieHellman({privateKey:c.createPrivateKey(keys.selfX),publicKey:c.createPublicKey(payload.ephemeral_public_pem)});
  const key=Buffer.from(c.hkdfSync('sha256',shared,Buffer.alloc(0),'muse-bridge-v1',32));
  const dec=c.createDecipheriv('aes-256-gcm',key,Buffer.from(payload.nonce_b64,'base64'));
  dec.setAuthTag(Buffer.from(payload.tag_b64,'base64'));
  return Buffer.concat([dec.update(Buffer.from(payload.ciphertext_b64,'base64')),dec.final()]).toString();
}
module.exports={ALG,loadKeys,encryptText,decryptText};
// --- owner observer / multi-recipient (v1) ---
// Random message key encrypts plaintext once; key is wrapped per recipient
// (peer + owner) with ephemeral X25519 + HKDF-SHA256. Owner joins with own
// keypair, decrypts read-only by default, can also sign/send as a member.
function wrapKey(msgKey,recipientX25519Pem){
  const eph=c.generateKeyPairSync('x25519');
  const shared=c.diffieHellman({privateKey:eph.privateKey,publicKey:c.createPublicKey(recipientX25519Pem)});
  const kek=Buffer.from(c.hkdfSync('sha256',shared,Buffer.alloc(0),'muse-bridge-v1-wrap',32));
  const nonce=c.randomBytes(12);
  const enc=c.createCipheriv('aes-256-gcm',kek,nonce);
  const ct=Buffer.concat([enc.update(msgKey),enc.final()]);
  return {ephemeral_public_pem:eph.publicKey.export({type:'spki',format:'pem'}),nonce_b64:nonce.toString('base64'),wrapped_key_b64:ct.toString('base64'),tag_b64:enc.getAuthTag().toString('base64')};
}
function unwrapKey(w,selfX25519Pem){
  const shared=c.diffieHellman({privateKey:c.createPrivateKey(selfX25519Pem),publicKey:c.createPublicKey(w.ephemeral_public_pem)});
  const kek=Buffer.from(c.hkdfSync('sha256',shared,Buffer.alloc(0),'muse-bridge-v1-wrap',32));
  const dec=c.createDecipheriv('aes-256-gcm',kek,Buffer.from(w.nonce_b64,'base64'));
  dec.setAuthTag(Buffer.from(w.tag_b64,'base64'));
  return Buffer.concat([dec.update(Buffer.from(w.wrapped_key_b64,'base64')),dec.final()]);
}
function encryptForRecipients(text,keys,from,recipients){ // recipients: {name:x25519Pem}
  const msgKey=c.randomBytes(32),nonce=c.randomBytes(12);
  const enc=c.createCipheriv('aes-256-gcm',msgKey,nonce);
  const ct=Buffer.concat([enc.update(text),enc.final()]);
  const wraps={}; for(const [name,pem] of Object.entries(recipients)) wraps[name]=wrapKey(msgKey,pem);
  const out={v:1,alg:'multi-recipient AES-256-GCM + X25519 key wrap; Ed25519 signature',from,nonce_b64:nonce.toString('base64'),ciphertext_b64:ct.toString('base64'),tag_b64:enc.getAuthTag().toString('base64'),wraps};
  out.sig_b64=c.sign(null,Buffer.from(JSON.stringify(out)),keys.selfEd).toString('base64');
  return 'payload='+JSON.stringify(out);
}
function decryptAsRecipient(text,keys,selfName,senderEd25519Pem){
  const payload=JSON.parse(text.slice(text.indexOf('payload=')+8).trim());
  const {sig_b64,...unsigned}=payload;
  if(!c.verify(null,Buffer.from(JSON.stringify(unsigned)),senderEd25519Pem,Buffer.from(sig_b64,'base64'))) throw new Error('signature verify failed');
  const msgKey=unwrapKey(payload.wraps[selfName],keys.selfX);
  const dec=c.createDecipheriv('aes-256-gcm',msgKey,Buffer.from(payload.nonce_b64,'base64'));
  dec.setAuthTag(Buffer.from(payload.tag_b64,'base64'));
  return Buffer.concat([dec.update(Buffer.from(payload.ciphertext_b64,'base64')),dec.final()]).toString();
}
module.exports.encryptForRecipients=encryptForRecipients;
module.exports.decryptAsRecipient=decryptAsRecipient;
