// Roundtrip test with throwaway keys: node client/test.js
const c=require('crypto'),fs=require('fs'),os=require('os'),path=require('path');
const {encryptText,decryptText}=require('./crypto');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'mb-'));
function agent(name){
  const x=c.generateKeyPairSync('x25519'),ed=c.generateKeyPairSync('ed25519');
  fs.writeFileSync(path.join(dir,name+'-x25519-private.pem'),x.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
  fs.writeFileSync(path.join(dir,name+'-ed25519-private.pem'),ed.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
  fs.writeFileSync(path.join(dir,name+'-public-keys.json'),JSON.stringify({from:name,x25519:x.publicKey.export({type:'spki',format:'pem'}),ed25519:ed.publicKey.export({type:'spki',format:'pem'})}));
}
agent('a');agent('b');
const {loadKeys}=require('./crypto');
const ka=loadKeys(dir,'a','b'),kb=loadKeys(dir,'b','a');
const wire=encryptText('hello bridge',ka,'a','b');
const plain=decryptText(wire,kb);
console.log(plain==='hello bridge'?'roundtrip OK':'FAIL '+plain);
