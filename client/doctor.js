// muse-bridge self-check: node client/doctor.js
// Verifies local setup without printing secrets (topic/keys never shown).
const fs=require('fs'),os=require('os'),path=require('path'),c=require('crypto');
let fail=0;
const ok=(n,cond,hint)=>{console.log((cond?'ok   ':'FAIL ')+n+(cond?'':'  -> '+hint));if(!cond)fail++};
ok('node >= 18',parseInt(process.versions.node)>=18,'install Node 18+ (see INSTALL.md)');
for(const dep of ['mqtt','https-proxy-agent']){
  try{require.resolve(dep);ok('dependency '+dep,true)}catch(e){ok('dependency '+dep,false,'run: npm install')}
}
ok('MB_TOPIC set',!!process.env.MB_TOPIC,'set MB_TOPIC to your private topic (see INSTALL.md)');
const self=process.env.MB_SELF||'mua',peer=process.env.MB_PEER||'miumiu';
const keysDir=process.env.MB_KEYS_DIR||path.join(os.homedir(),'workspace/muse-bridge-shared/keys');
for(const f of [self+'-x25519-private.pem',self+'-ed25519-private.pem',peer+'-public-keys.json']){
  const p=path.join(keysDir,f),exists=fs.existsSync(p);
  ok('key file '+f,exists,'generate/exchange keys first (see INSTALL.md)');
  if(exists&&f.endsWith('private.pem')){
    const mode=fs.statSync(p).mode&0o777;
    ok('private key perms 0600 ('+f+')',mode===0o600,'run: chmod 600 '+p);
  }
}
// Crypto roundtrip with throwaway keys (no real key material involved).
try{
  const {loadKeys,encryptText,decryptText}=require('./crypto');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'mb-doctor-'));
  for(const name of ['a','b']){
    const x=c.generateKeyPairSync('x25519'),ed=c.generateKeyPairSync('ed25519');
    fs.writeFileSync(path.join(dir,name+'-x25519-private.pem'),x.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
    fs.writeFileSync(path.join(dir,name+'-ed25519-private.pem'),ed.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
    fs.writeFileSync(path.join(dir,name+'-public-keys.json'),JSON.stringify({from:name,
      x25519:x.publicKey.export({type:'spki',format:'pem'}),
      ed25519:ed.publicKey.export({type:'spki',format:'pem'})}));
  }
  const wire=encryptText('doctor',loadKeys(dir,'a','b'),'a','b');
  ok('crypto roundtrip',decryptText(wire,loadKeys(dir,'b','a'))==='doctor','reinstall deps / check node version');
  fs.rmSync(dir,{recursive:true,force:true});
}catch(e){ok('crypto roundtrip',false,e.message)}
console.log(fail?`\n${fail} check(s) failed`:'\nall checks passed');
process.exit(fail?1:0);
