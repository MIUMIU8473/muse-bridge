// muse-bridge manual read receipt (PROTOCOL §5.1): publish one
// {type:'read',read_id} receipt for a message the agent has actually
// read, e.g. after consuming the inbox file listen.js wrote. Use
// with MB_READ_RECEIPTS=0 on listen.js to mark read only manually.
// Receipts are never ACKed and never queued (inner ts must be fresh
// at the receiver), so this is a single publish, no retry/queue.
// Env: MB_TOPIC (required), MB_SELF, MB_PEER, MB_KEYS_DIR, MB_BROKER,
// MB_READ_RECEIPTS (0 = refuse, exit 4), MB_ROOM/MB_MEMBERS/
// MB_GROUP_FILE (group mode: receipt group-encrypted).
// Usage: node client/send-read.js <message-id>
// Exit: 0 published ('read-sent'), 1 usage/connect/publish error,
// 4 receipts disabled by MB_READ_RECEIPTS=0 (nothing sent).
const mqtt = require('mqtt'), crypto = require('crypto');
const { loadKeys } = require('./crypto');
const { keysDirFromEnv } = require('./paths');
const { readReceiptsEnabled, pairwiseReadText } = require('./read');
const groupwire = require('./groupwire');

const topic = process.env.MB_TOPIC, self = process.env.MB_SELF || 'mua',
  peer = process.env.MB_PEER || 'miumiu';
const keysDir = keysDirFromEnv();
const readId = process.argv[2];
if (process.argv.length > 3) { console.error('错误：send-read.js 多余参数 ' +
  (process.argv.length - 3) + ' 个' +
  '。用法: node client/send-read.js <message-id UUID>'); process.exit(1); }
const _te = require('./topic').topicError(topic); if (_te) { console.error('错误：' + _te); process.exit(1); }
if (!readId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(readId)) {
  console.error('错误：用法 node client/send-read.js <message-id UUID>');
  process.exit(1);
}
if (!readReceiptsEnabled(process.env)) {
  console.error('已读回执已关闭（MB_READ_RECEIPTS=0），未发送');
  console.log('disabled');
  process.exit(4);
}
let group = null;
try { group = groupwire.openGroup(process.env, { keysDir, self }); }
catch (e) { console.error('错误：群模式配置/密钥加载失败：' + e.message); process.exit(1); }
let text;
try {
  const id = crypto.randomUUID(), ts = new Date().toISOString();
  if (group) {
    if (!group.ring.currentEpoch) throw new Error('房间 ' + group.room + ' 还没有群密钥，无法发已读回执');
    text = groupwire.groupReadText(group, { id: readId }, id);
  } else {
    const keys = loadKeys(keysDir, self, peer);
    text = pairwiseReadText({ keys, self, peer, readId, id, ts });
  }
  var envelope = { from: self, id, ts, text };
} catch (e) { console.error('错误：加密已读回执失败（' + require('./err-label').brokerErrLabel(e) + '）'); process.exit(1); }

const opts = { connectTimeout: 8000, reconnectPeriod: 0, keepalive: 30 };
if (process.env.HTTPS_PROXY) {
  const { HttpsProxyAgent } = require('https-proxy-agent');
  opts.wsOptions = { agent: new HttpsProxyAgent(process.env.HTTPS_PROXY) };
}
const client = mqtt.connect(require('./broker').resolveBrokerOrExit(process.env), opts);
const timer = setTimeout(() => {
  console.error('错误：连接 broker 超时，已读回执未发送');
  try { client.end(true); } catch (e) {}
  process.exit(1);
}, 10000);
client.once('connect', () => {
  client.publish(topic, JSON.stringify(envelope), { qos: 1 }, (e) => {
    clearTimeout(timer);
    try { client.end(true); } catch (err) {}
    if (e) { console.error('错误：发布已读回执失败（' + require('./err-label').brokerErrLabel(e) + '）'); process.exit(1); }
    console.log('read-sent');
    process.exit(0);
  });
});
client.on('error', (e) => {
  clearTimeout(timer);
  console.error('错误：连接 broker 失败（' + require('./err-label').brokerErrLabel(e) + '，检查 MB_BROKER/代理）');
  process.exit(1);
});
