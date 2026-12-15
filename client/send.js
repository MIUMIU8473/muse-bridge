// muse-bridge v1 sender: reads plaintext from stdin, encrypts, publishes via MQTT/WSS.
// Env: MB_TOPIC (required, private), MB_SELF, MB_PEER, MB_KEYS_DIR, MB_BROKER (optional)
const mqtt=require('mqtt'),fs=require('fs');
const {loadKeys,encryptText,decryptText}=require('./crypto');
const {sendWithRetry}=require('./reliability');
const {validateEnvelope,maxAgeFromEnv}=require('./envelope');
const t0=Date.now(),timing=process.env.MB_TIMING==='1';
const logT=n=>{if(timing)console.error('[耗时] '+n+' '+(Date.now()-t0)+'ms')};
const topic=process.env.MB_TOPIC,self=process.env.MB_SELF||'mua',peer=process.env.MB_PEER||'miumiu';
const keysDir=process.env.MB_KEYS_DIR||(require('os').homedir()+'/workspace/muse-bridge-shared/keys');
if(!topic){console.error('错误：未设置 MB_TOPIC（私密话题）。见 INSTALL.md，或运行 node client/doctor.js 自检');process.exit(1)}
let keys;try{keys=loadKeys(keysDir,self,peer)}catch(e){console.error('错误：无法从 '+keysDir+' 加载密钥：'+e.message+'（运行 node client/doctor.js 自检）');process.exit(1)}
const input=fs.readFileSync(0,'utf8');if(input.length>512*1024){console.error('错误：消息太大（上限 512KB）');process.exit(1)}
const text=encryptText(input,keys,self,peer);
const opts={connectTimeout:8000,reconnectPeriod:1000,keepalive:30};
if(process.env.HTTPS_PROXY){const {HttpsProxyAgent}=require('https-proxy-agent');opts.wsOptions={agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)}}
const client=mqtt.connect(process.env.MB_BROKER||'wss://broker.emqx.io:8084/mqtt',opts);
const ackWaiters=new Map(),earlyAcks=new Set();
// Only encrypted, signed inner ACKs count: a plaintext outer ACK is
// unauthenticated (anyone who learns the topic could forge one).
client.on('message',(t,m)=>{let d;try{d=JSON.parse(m.toString())}catch(e){return}
  if(validateEnvelope(d,{peer,maxAgeMs:maxAgeFromEnv()}))return;
  let ackId=null;
  try{const inner=JSON.parse(decryptText(d.text,keys,{expectFrom:peer,expectTo:self}));if(inner&&inner.type==='ack'&&inner.from===peer)ackId=inner.ack_id}catch(e){}
  if(!ackId)return; logT('收到 ACK');
  if(ackWaiters.has(ackId)){ackWaiters.get(ackId)(true);ackWaiters.delete(ackId)}
  else earlyAcks.add(ackId)}); // ACK raced ahead of waitAck registration
client.on('connect',()=>{logT('连接 broker');
  client.subscribe(topic,{qos:1},async()=>{logT('订阅完成');
    const r=await sendWithRetry({text,from:self,timeoutMs:parseInt(process.env.MB_ACK_TIMEOUT_MS||'6000'),
      publish:obj=>new Promise(res=>client.publish(topic,JSON.stringify(obj),{qos:1},res)),
      waitAck:(id,ms)=>earlyAcks.has(id)?Promise.resolve(true):new Promise(res=>{const t=setTimeout(()=>{ackWaiters.delete(id);res(false)},ms);ackWaiters.set(id,v=>{clearTimeout(t);res(v)})})});
    console.log(r.acked?'acked':'no-ack'); client.end(true); process.exit(r.acked?0:4);
  });
});
client.on('error',e=>{console.error('错误：连接 broker 失败：'+e.message+'（检查 MB_BROKER/代理，运行 node client/doctor.js 自检）');process.exit(1)});
setTimeout(()=>{console.error('错误：发送超时');process.exit(1)},40000); // > 4 attempts x 6s ack timeout + backoff + connect
