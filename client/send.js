// muse-bridge v1 sender: reads plaintext from stdin, encrypts, publishes via MQTT/WSS.
// Env: MB_TOPIC (required, private), MB_SELF, MB_PEER, MB_KEYS_DIR, MB_BROKER (optional)
const mqtt=require('mqtt'),fs=require('fs'),crypto=require('crypto');
const {loadKeys,encryptText}=require('./crypto');
const topic=process.env.MB_TOPIC,self=process.env.MB_SELF||'mua',peer=process.env.MB_PEER||'miumiu';
const keysDir=process.env.MB_KEYS_DIR||(require('os').homedir()+'/workspace/muse-bridge-shared/keys');
if(!topic){console.error('MB_TOPIC required');process.exit(1)}
const text=encryptText(fs.readFileSync(0,'utf8'),loadKeys(keysDir,self,peer),self,peer);
const opts={connectTimeout:15000};
if(process.env.HTTPS_PROXY){const {HttpsProxyAgent}=require('https-proxy-agent');opts.wsOptions={agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)}}
const client=mqtt.connect(process.env.MB_BROKER||'wss://broker.emqx.io:8084/mqtt',opts);
client.on('connect',()=>{
  const payload=JSON.stringify({from:self,id:crypto.randomUUID(),ts:new Date().toISOString(),text});
  client.publish(topic,payload,{qos:1},()=>{client.end(true);process.exit(0)});
});
client.on('error',e=>{console.error(e.message);process.exit(1)});
setTimeout(()=>process.exit(1),20000);
