// muse-bridge self-check: node client/doctor.js
// Verifies local setup without printing secrets (topic/keys never shown).
const fs=require('fs'),os=require('os'),path=require('path'),c=require('crypto');
let fail=0;
const ok=(n,cond,hint)=>{console.log((cond?'ok   ':'FAIL ')+n+(cond?'':'  -> '+hint));if(!cond)fail++};
ok('node >= 18',parseInt(process.versions.node)>=18,'请安装 Node 18 或更新版本（见 INSTALL.md）');
for(const dep of ['mqtt','https-proxy-agent']){
  try{require.resolve(dep);ok('dependency '+dep,true)}catch(e){ok('dependency '+dep,false,'运行 bash install.sh 或 npm install')}
}
ok('MB_TOPIC set',!!process.env.MB_TOPIC,'设置 MB_TOPIC 为你的私密话题（见 INSTALL.md）');
const self=process.env.MB_SELF||'mua',peer=process.env.MB_PEER||'miumiu';
const {keysDirFromEnv,isLegacyDir}=require('./paths');
const keysDir=keysDirFromEnv();
if(isLegacyDir(keysDir))console.log('warn 密钥在旧共享目录 '+keysDir+' -> 建议移到 ~/.muse-bridge/keys（或设置 MB_KEYS_DIR），私钥不要放在共享/同步文件夹');
for(const f of [self+'-x25519-private.pem',self+'-ed25519-private.pem',peer+'-public-keys.json']){
  const p=path.join(keysDir,f),exists=fs.existsSync(p);
  ok('key file '+f,exists,'先生成/交换密钥（见 INSTALL.md，或 bash install.sh --id <ID>）');
  if(exists&&f.endsWith('private.pem')){
    const mode=fs.statSync(p).mode&0o777;
    ok('private key perms 0600 ('+f+')',mode===0o600,'运行 chmod 600 '+p);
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
  ok('crypto roundtrip',decryptText(wire,loadKeys(dir,'b','a'))==='doctor','重装依赖 / 检查 Node 版本');
  fs.rmSync(dir,{recursive:true,force:true});
}catch(e){ok('crypto roundtrip',false,e.message)}
// Offline queue: opens cleanly, backlog/dead-letter counts, perms.
// Contents are ciphertext and are never printed.
try{
  const {openQueue,queueFileFromEnv}=require('./outbox');
  const q=openQueue(process.env,keysDir);
  if(!q)ok('offline queue disabled (MB_QUEUE=0)',true);
  else{
    const file=queueFileFromEnv(process.env,keysDir);
    ok('offline queue opens ('+q.size+' queued, '+q.deadLetters().length+' dead)',true);
    if(fs.existsSync(file)){
      const mode=fs.statSync(file).mode&0o777;
      ok('queue file perms 0600',mode===0o600,'运行 chmod 600 '+file);
    }
    if(q.corruptBackup)ok('queue file not corrupt',false,'损坏文件已隔离到 '+q.corruptBackup+'，人工检查后处理');
  }
}catch(e){ok('offline queue opens',false,e.message+'（检查 MB_QUEUE_FILE 路径/权限）')}
try{
  const {Dedup}=require('./reliability');
  const dedupFile=process.env.MB_DEDUP_FILE||path.join(path.dirname(keysDir),'dedup.json');
  if(process.env.MB_DEDUP==='0')ok('dedup persistence disabled (MB_DEDUP=0)',true);
  else{const dd=new Dedup(1000,{file:dedupFile});
    ok('dedup persistence opens ('+dd.seen.size+' ids remembered)',true);
    if(fs.existsSync(dedupFile))ok('dedup file perms 0600',(fs.statSync(dedupFile).mode&0o777)===0o600,'运行 chmod 600 '+dedupFile);}
}catch(e){ok('dedup persistence opens',false,e.message)}
console.log(fail?`\n${fail} 项检查未通过，按上面的提示修复`:'\n全部检查通过');
process.exit(fail?1:0);
