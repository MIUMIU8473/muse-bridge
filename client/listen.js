// muse-bridge v1 listener: waits for one peer message, decrypts, writes to inbox.
// Env: MB_TOPIC (required, private), MB_SELF, MB_PEER, MB_KEYS_DIR, MB_INBOX, MB_BROKER (optional)
// Usage: node client/listen.js [timeout-seconds]
const mqtt=require('mqtt'),fs=require('fs'),os=require('os'),path=require('path');
const {loadKeys,decryptText,encryptText}=require('./crypto');
const crypto=require('crypto');
function ackPayload(d){const inner=JSON.stringify({from:self,type:'ack',ack_id:d.id,ts:new Date().toISOString()});return JSON.stringify({from:self,id:crypto.randomUUID(),ts:new Date().toISOString(),text:encryptText(inner,keys,self,peer)})}
const {Dedup,ackFor}=require('./reliability');
const dedup=new Dedup();
const topic=process.env.MB_TOPIC,self=process.env.MB_SELF||'mua',peer=process.env.MB_PEER||'miumiu';
const keysDir=process.env.MB_KEYS_DIR||(os.homedir()+'/workspace/muse-bridge-shared/keys');
const inbox=process.env.MB_INBOX||(os.homedir()+'/workspace/muse-bridge-shared/inbox');
if(!topic){console.error('MB_TOPIC required');process.exit(1)}
const keys=loadKeys(keysDir,self,peer);
const secs=parseInt(process.argv[2]||'240');
const opts={connectTimeout:15000};
if(process.env.HTTPS_PROXY){const {HttpsProxyAgent}=require('https-proxy-agent');opts.wsOptions={agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)}}
const client=mqtt.connect(process.env.MB_BROKER||'wss://broker.emqx.io:8084/mqtt',opts);
const timer=setTimeout(()=>{client.end(true);process.exit(2)},secs*1000);
client.on('connect',()=>client.subscribe(topic,{qos:1}));
client.on('message',(t,m)=>{
  let d; try{d=JSON.parse(m.toString())}catch(e){return}
  if(d.from!==peer||d.type==='ack') return;
  // Decrypt (and verify) before dedup/ACK: an invalid or plaintext
  // message must not consume the id or be ACKed, so a valid retry
  // with the same id is still delivered and ACKed.
  let plain; try{plain=decryptText(d.text||'',keys)}catch(e){console.error('decrypt failed, no ACK');return}
  try{const inner=JSON.parse(plain);if(inner&&inner.type==='ack')return}catch(e){}
  if(d.id&&!dedup.check(d.id)){client.publish(topic,ackPayload(d),{qos:1});return}
  clearTimeout(timer);
  const ts=new Date().toISOString().replace(/[-:T]/g,'').slice(0,14);
  const name=`${peer}-realtime-${ts}.txt`;
  fs.mkdirSync(inbox,{recursive:true});
  fs.writeFileSync(path.join(inbox,name),plain+'\n',{mode:0o600});
  console.log(name);
  const done=()=>{client.end(true);process.exit(0)};
  if(d.id) client.publish(topic,ackPayload(d),{qos:1},done); else done();
});
client.on('error',e=>{console.error(e.message);process.exit(3)});
