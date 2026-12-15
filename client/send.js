// muse-bridge v1 sender: reads plaintext from stdin, encrypts, publishes via MQTT/WSS.
// Env: MB_TOPIC (required, private), MB_SELF, MB_PEER, MB_KEYS_DIR, MB_BROKER (optional)
const mqtt=require('mqtt'),fs=require('fs'),crypto=require('crypto');
const {loadKeys,encryptText,decryptText}=require('./crypto');
const {sendWithRetry}=require('./reliability');
const topic=process.env.MB_TOPIC,self=process.env.MB_SELF||'mua',peer=process.env.MB_PEER||'miumiu';
const keysDir=process.env.MB_KEYS_DIR||(require('os').homedir()+'/workspace/muse-bridge-shared/keys');
if(!topic){console.error('error: MB_TOPIC is not set (private topic). See INSTALL.md / run: node client/doctor.js');process.exit(1)}
let keys;try{keys=loadKeys(keysDir,self,peer)}catch(e){console.error('error: cannot load keys from '+keysDir+': '+e.message+' (run: node client/doctor.js)');process.exit(1)}
const input=fs.readFileSync(0,'utf8');if(input.length>512*1024){console.error('error: message too large (max 512KB)');process.exit(1)}
const text=encryptText(input,keys,self,peer);
const opts={connectTimeout:8000,reconnectPeriod:2000,keepalive:30};
if(process.env.HTTPS_PROXY){const {HttpsProxyAgent}=require('https-proxy-agent');opts.wsOptions={agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)}}
const client=mqtt.connect(process.env.MB_BROKER||'wss://broker.emqx.io:8084/mqtt',opts);
const ackWaiters=new Map(),earlyAcks=new Set();
// Only encrypted, signed inner ACKs count: a plaintext outer ACK is
// unauthenticated (anyone who learns the topic could forge one).
client.on('message',(t,m)=>{let d;try{d=JSON.parse(m.toString())}catch(e){return}
  if(d.from!==peer||!d.text)return;
  let ackId=null;
  try{const inner=JSON.parse(decryptText(d.text,keys));if(inner&&inner.type==='ack')ackId=inner.ack_id}catch(e){}
  if(!ackId)return;
  if(ackWaiters.has(ackId)){ackWaiters.get(ackId)(true);ackWaiters.delete(ackId)}
  else earlyAcks.add(ackId)}); // ACK raced ahead of waitAck registration
client.on('connect',()=>{
  client.subscribe(topic,{qos:1},async()=>{
    const r=await sendWithRetry({text,from:self,timeoutMs:parseInt(process.env.MB_ACK_TIMEOUT_MS||'10000'),
      publish:obj=>new Promise(res=>client.publish(topic,JSON.stringify(obj),{qos:1},res)),
      waitAck:(id,ms)=>earlyAcks.has(id)?Promise.resolve(true):new Promise(res=>{const t=setTimeout(()=>{ackWaiters.delete(id);res(false)},ms);ackWaiters.set(id,v=>{clearTimeout(t);res(v)})})});
    console.log(r.acked?'acked':'no-ack'); client.end(true); process.exit(r.acked?0:4);
  });
});
client.on('error',e=>{console.error('error: broker connection failed: '+e.message+' (check MB_BROKER/proxy, run: node client/doctor.js)');process.exit(1)});
setTimeout(()=>process.exit(1),70000); // > 4 attempts x 10s ack timeout + backoff
