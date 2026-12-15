// muse-bridge v1 listener: waits for one peer message, decrypts, writes to inbox.
// Env: MB_TOPIC (required, private), MB_SELF, MB_PEER, MB_KEYS_DIR, MB_INBOX, MB_BROKER (optional)
// Usage: node client/listen.js [timeout-seconds]
const mqtt=require('mqtt'),fs=require('fs'),os=require('os'),path=require('path');
const {loadKeys,decryptText,encryptText}=require('./crypto');
const {validateEnvelope,maxAgeFromEnv}=require('./envelope');
const crypto=require('crypto');
function ackPayload(d){const inner=JSON.stringify({from:self,type:'ack',ack_id:d.id,ts:new Date().toISOString()});return JSON.stringify({from:self,id:crypto.randomUUID(),ts:new Date().toISOString(),text:encryptText(inner,keys,self,peer)})}
const {Dedup}=require('./reliability');
const dedup=new Dedup();
const topic=process.env.MB_TOPIC,self=process.env.MB_SELF||'mua',peer=process.env.MB_PEER||'miumiu';
const keysDir=process.env.MB_KEYS_DIR||(os.homedir()+'/workspace/muse-bridge-shared/keys');
const inbox=process.env.MB_INBOX||(os.homedir()+'/workspace/muse-bridge-shared/inbox');
if(!topic){console.error('错误：未设置 MB_TOPIC（私密话题）。见 INSTALL.md，或运行 node client/doctor.js 自检');process.exit(1)}
let keys;try{keys=loadKeys(keysDir,self,peer)}catch(e){console.error('错误：无法从 '+keysDir+' 加载密钥：'+e.message+'（运行 node client/doctor.js 自检）');process.exit(1)}
const secs=parseInt(process.argv[2]||'240');
const opts={connectTimeout:8000,reconnectPeriod:1000,keepalive:30};
if(process.env.HTTPS_PROXY){const {HttpsProxyAgent}=require('https-proxy-agent');opts.wsOptions={agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)}}
const client=mqtt.connect(process.env.MB_BROKER||'wss://broker.emqx.io:8084/mqtt',opts);
const timer=setTimeout(()=>{client.end(true);process.exit(2)},secs*1000);
client.on('connect',()=>client.subscribe(topic,{qos:1}));
client.on('message',(t,m)=>{
  if(m.length>1024*1024)return; // oversized: drop, no ACK
  let d; try{d=JSON.parse(m.toString())}catch(e){return}
  // Envelope sanity + replay window first (cheap), then decrypt/verify
  // before dedup/ACK: an invalid, stale or plaintext message must not
  // consume the id or be ACKed, so a valid retry is still delivered.
  const bad=validateEnvelope(d,{peer,maxAgeMs:maxAgeFromEnv()});
  if(bad){console.error('丢弃不合法信封：'+bad);return}
  let plain; try{plain=decryptText(d.text,keys,{expectFrom:peer,expectTo:self})}
  catch(e){console.error('解密/验签失败，不回 ACK：'+e.message);return}
  try{const inner=JSON.parse(plain);if(inner&&inner.type==='ack')return}catch(e){}
  if(!dedup.check(d.id)){client.publish(topic,ackPayload(d),{qos:1});return}
  clearTimeout(timer);
  const ts=new Date().toISOString().replace(/[-:T]/g,'').slice(0,14);
  const name=`${peer}-realtime-${ts}-${crypto.randomBytes(3).toString('hex')}.txt`;
  fs.mkdirSync(inbox,{recursive:true,mode:0o700});
  fs.writeFileSync(path.join(inbox,name),plain+'\n',{mode:0o600,flag:'wx'});
  console.log(name);
  client.publish(topic,ackPayload(d),{qos:1},()=>{client.end(true);process.exit(0)});
});
client.on('error',e=>{console.error('错误：连接 broker 失败：'+e.message+'（检查 MB_BROKER/代理，运行 node client/doctor.js 自检）');process.exit(3)});
