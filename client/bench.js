// muse-bridge 往返耗时实测：node client/bench.js [次数]
// 用随机临时话题测 broker 连接/订阅/发布回环耗时，不打扰真实对方，
// 不打印 MB_TOPIC。MB_BROKER / HTTPS_PROXY 与 send/listen 相同。
const mqtt = require('mqtt'), crypto = require('crypto');
const { cliInt } = require('./env-int');
if (process.argv.length > 3) { console.error('错误：bench.js 多余参数 ' +
  (process.argv.length - 3) + ' 个。用法: node client/bench.js [次数]'); process.exit(1); }
const N = cliInt(process.argv[2] || '10', { min: 1, max: 100 });
if (N === null) { console.error('错误：次数必须是1-100的整数'); process.exit(1); }
const topic = 'mb-bench/' + crypto.randomBytes(12).toString('hex');
const opts = { connectTimeout: 8000, reconnectPeriod: 1000 };
if (process.env.HTTPS_PROXY) {
  const { HttpsProxyAgent } = require('https-proxy-agent');
  opts.wsOptions = { agent: new HttpsProxyAgent(process.env.HTTPS_PROXY) };
}
const t0 = Date.now();
const client = mqtt.connect(require('./broker').resolveBrokerOrExit(process.env), opts);
const rtts = [];
let sent = 0;
function send() {
  sent = Date.now();
  client.publish(topic, JSON.stringify({
    from: 'bench', id: crypto.randomUUID(),
    ts: new Date().toISOString(), text: 'x'.repeat(500),
  }), { qos: 1 });
}
client.on('connect', () => {
  console.log('连接耗时 ms:', Date.now() - t0);
  const ts = Date.now();
  client.subscribe(topic, { qos: 1 }, () => {
    console.log('订阅耗时 ms:', Date.now() - ts);
    send();
  });
});
client.on('message', () => {
  rtts.push(Date.now() - sent);
  if (rtts.length < N) return send();
  const s = [...rtts].sort((a, b) => a - b);
  console.log('回环往返 ms:', rtts.join(','));
  console.log(`中位 ${s[Math.floor(s.length / 2)]} ms，最大 ${s[s.length - 1]} ms（${N} 次）`);
  client.end(true);
  process.exit(0);
});
client.on('error', e => { console.error('错误：连接 broker 失败（' + require('./err-label').brokerErrLabel(e) + '）' + '（检查 MB_BROKER/代理，运行 node client/doctor.js）'); process.exit(1); });
setTimeout(() => { console.error('错误：实测超时'); process.exit(1); }, 60000);
