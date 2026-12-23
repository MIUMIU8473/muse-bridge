// doctor self-check: newcomer-facing env/keys/daemon/epoch gaps.
// Spawns doctor.js against throwaway dirs; no broker, no real keys.
const assert = require('assert'), c = require('crypto');
const fs = require('fs'), os = require('os'), path = require('path');
const { spawnSync } = require('child_process');

let n = 0;
const check = (name, fn) => { fn(); n++; console.log('ok -', name); };

function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-doctor-test-'));
  const keys = path.join(dir, 'keys');
  fs.mkdirSync(keys);
  for (const name of ['newmuse', 'miumiu']) {
    const x = c.generateKeyPairSync('x25519');
    const ed = c.generateKeyPairSync('ed25519');
    if (name === 'newmuse') {
      fs.writeFileSync(path.join(keys, name + '-x25519-private.pem'),
        x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
      fs.writeFileSync(path.join(keys, name + '-ed25519-private.pem'),
        ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    }
    fs.writeFileSync(path.join(keys, name + '-public-keys.json'), JSON.stringify({
      from: name,
      x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
      ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }) }));
  }
  return { dir, keys };
}
function run(env) {
  const r = spawnSync(process.execPath,
    [path.join(__dirname, 'doctor.js')],
    { env: { ...process.env, ...env }, encoding: 'utf8', timeout: 30000 });
  return { out: (r.stdout || '') + (r.stderr || ''), status: r.status };
}
const base = (f) => ({ MB_TOPIC: 'test-topic-123456', MB_SELF: 'newmuse',
  MB_PEER: 'miumiu', MB_KEYS_DIR: f.keys,
  MB_QUEUE_FILE: path.join(f.dir, 'queue.json'),
  MB_VISIBILITY_FILE: path.join(f.dir, 'visibility.json'),
  MB_AUDIT_FILE: path.join(f.dir, 'audit.jsonl'), MB_AUDIT: '',
  MB_DEDUP_FILE: path.join(f.dir, 'dedup.json'),
  MB_DAEMON_SOCKET: path.join(f.dir, 'daemon.sock'),
  MB_ROOM: '', MB_MEMBERS: '', MB_PEERS: '', MB_BROKER: '',
  MB_GUARDIAN_SOURCE: '', MB_UNIT_FILE: '', MB_ENDPOINT: '', MB_INBOX: f.dir,
  HTTPS_PROXY: '', https_proxy: '', NODE_USE_ENV_PROXY: '',
  MB_PROXY_ENV: path.join(f.dir, 'proxy.env') });

check('clean newcomer setup passes; guardian/daemon are warn not FAIL', () => {
  const f = fixture();
  const r = run(base(f));
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn MB_GUARDIAN_SOURCE 未写/);
  assert.match(r.out, /warn daemon 未跑/);
  assert.match(r.out, /成员公钥 miumiu 可解析/);
  assert.match(r.out, /硬检查全部通过/);
});

check('env hard errors FAIL with plain-language hints', () => {
  const f = fixture();
  const r = run({ ...base(f), MB_BROKER: 'mqtt://nope',
    MB_ROOM: 'muc-3', MB_MEMBERS: 'miumiu,taotao,owner',
    MB_ENDPOINT: 'phone', MB_GUARDIAN_SOURCE: 'systemd' });
  assert.strictEqual(r.status, 1, r.out);
  assert.match(r.out, /FAIL MB_BROKER 格式/);
  assert.match(r.out, /FAIL MB_MEMBERS 含自己/);
  assert.match(r.out, /FAIL MB_ENDPOINT 合法/);
  // bare systemd is illegal enum: warn-degrade, not a hard fail by itself
  assert.match(r.out, /warn MB_GUARDIAN_SOURCE 非法/);
  assert.ok(!r.out.includes('(systemd)'), r.out); // raw value not logged
  assert.ok(!r.out.includes('当前=phone'), r.out);
});

check('missing/corrupt member public keys named, not silent', () => {
  const f = fixture();
  fs.writeFileSync(path.join(f.keys, 'taotao-public-keys.json'), '{broken');
  const r = run({ ...base(f), MB_PEERS: 'miumiu,taotao,ghost' });
  assert.strictEqual(r.status, 1, r.out);
  assert.match(r.out, /FAIL 成员公钥 taotao 可解析/);
  assert.match(r.out, /FAIL 成员公钥 ghost/);
  assert.match(r.out, /请 ghost 把 public-keys\.json 发给你/);
  const good = JSON.parse(fs.readFileSync(path.join(f.keys, 'miumiu-public-keys.json'), 'utf8'));
  fs.writeFileSync(path.join(f.keys, 'taotao-public-keys.json'),
    JSON.stringify({ from: 'taotao', x25519: good.ed25519, ed25519: good.x25519 }));
  const r2 = run({ ...base(f), MB_PEERS: 'miumiu,taotao' });
  assert.strictEqual(r2.status, 1, r2.out);
  assert.match(r2.out, /FAIL 成员公钥 taotao 可解析/);
  const selfGood = JSON.parse(fs.readFileSync(path.join(f.keys, 'newmuse-public-keys.json'), 'utf8'));
  fs.writeFileSync(path.join(f.keys, 'newmuse-public-keys.json'),
    JSON.stringify({ from: 'newmuse', x25519: selfGood.ed25519, ed25519: selfGood.x25519 }));
  const r3 = run(base(f));
  assert.strictEqual(r3.status, 1, r3.out);
  assert.match(r3.out, /FAIL 自己 public-keys\.json 可解析/);
});

check('group ring mismatch/epoch0 reported in plain language', () => {
  const f = fixture();
  let r = run({ ...base(f), MB_ROOM: 'muc-3',
    MB_MEMBERS: 'newmuse,miumiu,owner' });
  assert.match(r.out, /warn 群密钥 ring 不存在（epoch 0）/);
  assert.match(r.out, /FAIL 成员公钥 owner/); // owner key missing, named
  const { GroupKeyRing } = require('./group');
  const ring = new GroupKeyRing('other-room');
  ring.save(path.join(f.keys, 'muc-3-group.json'));
  r = run({ ...base(f), MB_ROOM: 'muc-3',
    MB_MEMBERS: 'newmuse,miumiu' });
  assert.strictEqual(r.status, 1, r.out);
  assert.match(r.out, /FAIL 群 ring 房间一致 \(other-room\)/);
});

check('proxy/inbox gaps named (unit env lesson)', () => {
  const f = fixture();
  let r = run({ ...base(f), HTTPS_PROXY: 'http://127.0.0.1:9' });
  assert.match(r.out, /warn 代理变量不齐/);
  r = run({ ...base(f), MB_INBOX: path.join(f.dir, 'nope', 'inbox') });
  assert.strictEqual(r.status, 1, r.out);
  assert.match(r.out, /FAIL MB_INBOX 可写/);
  assert.match(r.out, /mkdir -p/);
});

check('unset MB_SELF/MB_PEER warn + infer self from sole private key', () => {
  const f = fixture();
  const r = run({ ...base(f), MB_SELF: '', MB_PEER: '' });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn MB_SELF 未设置/);
  assert.match(r.out, /推断为 newmuse/);
  assert.match(r.out, /warn MB_PEER 未设置/);
  assert.doesNotMatch(r.out, /FAIL key file mua-/);
});

check('peer==self warns instead of faking green on own public key', () => {
  const f = fixture();
  // sole private key is miumiu's: self infers to miumiu while MB_PEER
  // defaults to miumiu too (taotao's static-review edge, 2026-12-18)
  fs.rmSync(path.join(f.keys, 'newmuse-x25519-private.pem'));
  fs.rmSync(path.join(f.keys, 'newmuse-ed25519-private.pem'));
  const x = c.generateKeyPairSync('x25519');
  const ed = c.generateKeyPairSync('ed25519');
  fs.writeFileSync(path.join(f.keys, 'miumiu-x25519-private.pem'),
    x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(f.keys, 'miumiu-ed25519-private.pem'),
    ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  // G46 pairing check: own public file must match these privates.
  fs.writeFileSync(path.join(f.keys, 'miumiu-public-keys.json'),
    JSON.stringify({ from: 'miumiu',
      x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
      ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }) }));
  const r = run({ ...base(f), MB_SELF: '', MB_PEER: '' });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /推断为 miumiu/);
  assert.match(r.out, /warn MB_PEER 与自己相同 \(miumiu\)/);
});

check('systemd guardian claimed but unit missing warns, not FAIL', () => {
  const f = fixture();
  // unit names differ per end: path comes from MB_UNIT_FILE only
  const missing = path.join(f.dir, 'muc-daemon.service');
  const r = run({ ...base(f), MB_GUARDIAN_SOURCE: 'systemd-system',
    MB_UNIT_FILE: missing });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn guardian unit 文件不存在/);
  assert.match(r.out, /muc-daemon\.service/);
  fs.writeFileSync(missing, '[Unit]\n');
  const r2 = run({ ...base(f), MB_GUARDIAN_SOURCE: 'systemd-user',
    MB_UNIT_FILE: missing });
  assert.strictEqual(r2.status, 0, r2.out);
  assert.doesNotMatch(r2.out, /guardian unit 文件不存在/);
  // systemd claimed but MB_UNIT_FILE unset: warn, cannot verify
  const r3 = run({ ...base(f), MB_GUARDIAN_SOURCE: 'systemd-system' });
  assert.strictEqual(r3.status, 0, r3.out);
  assert.match(r3.out, /warn MB_UNIT_FILE 未设置/);
  // MB_UNIT_FILE unset: classification is unit-unknown, and the
  // daemon-down line names it instead of staying silent
  assert.match(r3.out, /分类=unit 未核/);
  // a directory at MB_UNIT_FILE is not a unit file
  const dirUnit = path.join(f.dir, 'dir.service');
  fs.mkdirSync(dirUnit);
  const r5 = run({ ...base(f), MB_GUARDIAN_SOURCE: 'systemd-system',
    MB_UNIT_FILE: dirUnit });
  assert.match(r5.out, /warn guardian unit 文件不存在/);
  // placeholder path: unit-unknown, value never echoed
  const r6 = run({ ...base(f), MB_GUARDIAN_SOURCE: 'systemd-system',
    MB_UNIT_FILE: '<your-unit>.service' });
  assert.match(r6.out, /warn guardian unit 未核/);
  assert.ok(!r6.out.includes('<your-unit>'), r6.out);
  // manual guardian never triggers the unit check
  const r4 = run({ ...base(f), MB_GUARDIAN_SOURCE: 'manual',
    MB_UNIT_FILE: path.join(f.dir, 'no-such.service') });
  assert.doesNotMatch(r4.out, /guardian unit 文件不存在|MB_UNIT_FILE 未设置/);
});

check('legacy shared keys dir warn is counted in the summary', () => {
  const f = fixture();
  // isLegacyDir keys off os.homedir() ($HOME): stage the fixture keys
  // under $HOME/workspace/muse-bridge-shared/keys to trigger it.
  const legacy = path.join(f.dir, 'workspace', 'muse-bridge-shared', 'keys');
  fs.mkdirSync(legacy, { recursive: true });
  for (const name of fs.readdirSync(f.keys))
    fs.copyFileSync(path.join(f.keys, name), path.join(legacy, name));
  const r = run({ ...base(f), HOME: f.dir, MB_KEYS_DIR: legacy });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn 密钥在旧共享目录/);
  // every printed warn line must be in the summary count (doctor.js:95
  // used to console.log directly and undercount by 1, 2026-12-19)
  const printed = r.out.split('\n').filter(l => l.startsWith('warn ')).length;
  const m = r.out.match(/硬检查全部通过，(\d+) 条 warn/);
  assert.ok(m, r.out);
  assert.strictEqual(Number(m[1]), printed, r.out);
});

check('corrupt visibility/audit files named with counts, not silent', () => {
  const f = fixture();
  let r = run(base(f));
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /visibility 状态文件不存在（默认关）/);
  assert.match(r.out, /audit 文件不存在（尚无记录）/);
  fs.writeFileSync(path.join(f.dir, 'visibility.json'), '{broken SECRET');
  fs.writeFileSync(path.join(f.dir, 'audit.jsonl'),
    JSON.stringify({ ts: new Date().toISOString(), type: 'owner-view' }) +
    '\n{broken SECRET-LINE\n' +
    JSON.stringify({ ts: 'nope', type: 'owner-view' }) + '\n');
  r = run(base(f));
  assert.strictEqual(r.status, 1, r.out);
  assert.match(r.out, /FAIL visibility 状态文件可解析/);
  assert.match(r.out, /FAIL audit 文件可解析 \(3 条\)/);
  assert.match(r.out, /损坏行 1、时间戳无效 1/);
  assert.ok(!r.out.includes('SECRET'), r.out);
});


check('wide keys/inbox dirs warn (not FAIL), missing dir not double-reported', () => {
  const f = fixture();
  fs.chmodSync(f.keys, 0o755);
  const inbox = path.join(f.dir, 'inbox');
  fs.mkdirSync(inbox); fs.chmodSync(inbox, 0o755);
  let r = run({ ...base(f), MB_INBOX: inbox });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn keys 目录权限过宽 \(755\)/);
  assert.match(r.out, /warn MB_INBOX 目录权限过宽 \(755\)/);
  assert.match(r.out, /chmod 700/);
  fs.chmodSync(f.keys, 0o700); fs.chmodSync(inbox, 0o700);
  r = run({ ...base(f), MB_INBOX: inbox });
  assert.strictEqual(r.status, 0, r.out);
  assert.ok(!r.out.includes('权限过宽'), r.out);
  r = run({ ...base(f), MB_INBOX: path.join(f.dir, 'nope') });
  assert.match(r.out, /FAIL MB_INBOX 可写/);
  assert.ok(!r.out.includes('MB_INBOX 目录权限过宽'), r.out);
});

check('wide env file warns (not FAIL), content never echoed', () => {
  const f = fixture();
  const envFile = path.join(f.dir, 'muse-bridge.env');
  fs.writeFileSync(envFile, 'MB_TOPIC=SECRET-TOPIC-VALUE\n');
  fs.chmodSync(envFile, 0o644);
  let r = run({ ...base(f), MB_ENV_FILE: envFile });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn env 文件权限过宽 \(644\)/);
  assert.ok(!r.out.includes('SECRET-TOPIC-VALUE'), r.out);
  fs.chmodSync(envFile, 0o600);
  r = run({ ...base(f), MB_ENV_FILE: envFile });
  assert.strictEqual(r.status, 0, r.out);
  assert.ok(!r.out.includes('env 文件权限过宽'), r.out);
});

check('throwaway tmp: wx writes, rmSync failure warns path+code', () => {
  const f = fixture();
  // Preload patches fs in the doctor child: record writeFileSync
  // flags for throwaway files, make rmSync of the throwaway dir
  // fail EPERM (private keys would linger silently without warn).
  const record = path.join(f.dir, 'record.json');
  const preload = path.join(f.dir, 'preload.js');
  fs.writeFileSync(preload, `
    const fs = require('fs');
    const rec = { writes: [], rmPath: null };
    const realWrite = fs.writeFileSync, realRm = fs.rmSync;
    fs.writeFileSync = (p, data, opts) => {
      if (String(p).includes('mb-doctor-'))
        rec.writes.push({ p: String(p), flag: opts && opts.flag });
      return realWrite(p, data, opts);
    };
    fs.rmSync = (p, opts) => {
      if (String(p).includes('mb-doctor-')) {
        rec.rmPath = String(p);
        realWrite(process.env.MB_TEST_RECORD, JSON.stringify(rec));
        throw Object.assign(new Error('operation not permitted'),
          { code: 'EPERM' });
      }
      return realRm(p, opts);
    };
  `);
  const r = run({ ...base(f), MB_TEST_RECORD: record,
    NODE_OPTIONS: '--require ' + preload });
  assert.strictEqual(r.status, 0, r.out); // warn, not FAIL
  const rec = JSON.parse(fs.readFileSync(record, 'utf8'));
  assert.strictEqual(rec.writes.length, 6, JSON.stringify(rec));
  assert.ok(rec.writes.every(w => w.flag === 'wx'),
    JSON.stringify(rec.writes));
  assert.ok(rec.rmPath && fs.existsSync(rec.rmPath),
    'throwaway dir left behind by failed rmSync');
  assert.match(r.out, /warn doctor throwaway tmp 清理失败/);
  assert.ok(r.out.includes(rec.rmPath) && r.out.includes('EPERM'), r.out);
  assert.match(r.out, /手动删除/);
  fs.rmSync(rec.rmPath, { recursive: true, force: true });
});

check('read/stat failures carry cause, not silent (3 spots)', () => {
  const f = fixture();
  const file = path.join(f.dir, 'a-file');
  fs.writeFileSync(file, 'x');
  // 1) keys dir unreadable (ENOTDIR): inference failure named,
  //    distinct from empty dir.
  let r = run({ ...base(f), MB_SELF: '', MB_KEYS_DIR: file });
  assert.match(r.out, /warn MB_SELF 未设置且推断失败/);
  assert.ok(r.out.includes('ENOTDIR') && r.out.includes(file), r.out);
  // 2) inbox missing: FAIL hint carries ENOENT; inbox=file: not-dir.
  r = run({ ...base(f), MB_INBOX: path.join(f.dir, 'nope', 'inbox') });
  assert.match(r.out, /FAIL MB_INBOX 可写/);
  assert.ok(r.out.includes('错误码 ENOENT'), r.out);
  r = run({ ...base(f), MB_INBOX: file });
  assert.match(r.out, /FAIL MB_INBOX 可写/);
  assert.ok(r.out.includes('不是目录'), r.out);
  // 3) dir stat non-ENOENT warns; plain ENOENT does not double-report.
  r = run({ ...base(f), MB_KEYS_DIR: path.join(file, 'keys'),
    MB_INBOX: path.join(file, 'inbox') });
  assert.match(r.out, /warn keys 目录 stat 失败/);
  assert.match(r.out, /warn MB_INBOX 目录 stat 失败/);
  assert.ok(r.out.includes('ENOTDIR'), r.out);
  r = run({ ...base(f), MB_KEYS_DIR: path.join(f.dir, 'no-keys'),
    MB_INBOX: path.join(f.dir, 'no-inbox') });
  assert.ok(!r.out.includes('stat 失败'), r.out);
});

check('unknown MB_* vars warn by name, known shell vars do not', () => {
  const f = fixture();
  const r = run({ ...base(f), MB_ROOMM: 'muc-3', MB_TOPCI: 'x',
    MB_UNIT_NAME: 'muc-daemon.service', MB_TEST_RECORD: '' });
  assert.strictEqual(r.status, 0, r.out); // warn only, never FAIL
  assert.match(r.out, /warn 未知环境变量 MB_ROOMM/);
  assert.match(r.out, /warn 未知环境变量 MB_TOPCI/);
  assert.ok(!r.out.includes('未知环境变量 MB_UNIT_NAME'), r.out);
  assert.ok(!r.out.includes('未知环境变量 MB_TEST_RECORD'), r.out);
});


check('illegal MB_ENDPOINT/MB_GUARDIAN_SOURCE named, values not logged', () => {
  const f = fixture();
  const r = run({ ...base(f), MB_ENDPOINT: 'pasted-secret-ep',
    MB_GUARDIAN_SOURCE: 'pasted-secret-gs' });
  assert.match(r.out, /MB_ENDPOINT 合法/);
  assert.match(r.out, /MB_GUARDIAN_SOURCE 非法/);
  assert.ok(!r.out.includes('pasted-secret-ep'), r.out);
  assert.ok(!r.out.includes('pasted-secret-gs'), r.out);
});

check('placeholder MB_* values warn by name only, never FAIL or echo', () => {
  const f = fixture();
  const r = run({ ...base(f), MB_STATE_DIR: '__MB_STATE_DIR__',
    MB_UNIT_FILE: '<your-unit>.service' });
  assert.strictEqual(r.status, 0, r.out); // warn only
  assert.match(r.out, /warn 环境变量 MB_STATE_DIR 仍是模板占位符/);
  assert.match(r.out, /warn 环境变量 MB_UNIT_FILE 仍是模板占位符/);
  assert.ok(!r.out.includes('__MB_STATE_DIR__'), r.out);
  assert.ok(!r.out.includes('<your-unit>'), r.out);
  const clean = run(base(f));
  assert.ok(!clean.out.includes('仍是模板占位符'), clean.out);
});


check('G46 ring extra member FAILs (still decrypts), configured extra warns', () => {
  const f = fixture();
  const { GroupKeyRing } = require('./group');
  const ring = new GroupKeyRing('muc-3');
  ring.install(5, Buffer.alloc(32, 7), ['newmuse', 'miumiu', 'removed']);
  ring.save(path.join(f.keys, 'muc-3-group.json'));
  const r = run({ ...base(f), MB_ROOM: 'muc-3',
    MB_MEMBERS: 'newmuse,miumiu' });
  assert.strictEqual(r.status, 1, r.out);
  assert.match(r.out, /FAIL ring 成员都在 MB_MEMBERS 内/);
  assert.match(r.out, /ring 多出 removed/);
  assert.match(r.out, /仍可解密/);
  assert.match(r.out, /只报不自动轮换/);
  const pub = JSON.parse(fs.readFileSync(
    path.join(f.keys, 'miumiu-public-keys.json'), 'utf8'));
  fs.writeFileSync(path.join(f.keys, 'newcomer-public-keys.json'),
    JSON.stringify({ ...pub, from: 'newcomer' }));
  const ring2 = new GroupKeyRing('muc-3');
  ring2.install(5, Buffer.alloc(32, 7), ['newmuse', 'miumiu']);
  ring2.save(path.join(f.keys, 'muc-3-group.json'));
  const r2 = run({ ...base(f), MB_ROOM: 'muc-3',
    MB_MEMBERS: 'newmuse,miumiu,newcomer' });
  assert.match(r2.out, /warn MB_MEMBERS 与 ring 成员不一致/);
  assert.match(r2.out, /MB_MEMBERS 多出 newcomer/);
  assert.ok(!r2.out.includes('FAIL ring 成员'), r2.out);
});

check('G46 own private keys parse/type/pairing verified, no material echoed', () => {
  const f = fixture();
  let r = run(base(f));
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /自己私钥可解析 \(x25519\)/);
  assert.match(r.out, /自己私钥与 public-keys\.json 配对 \(ed25519\)/);
  // mismatched public file (valid PEMs, someone else's x25519)
  const selfPub = JSON.parse(fs.readFileSync(
    path.join(f.keys, 'newmuse-public-keys.json'), 'utf8'));
  const peerPub = JSON.parse(fs.readFileSync(
    path.join(f.keys, 'miumiu-public-keys.json'), 'utf8'));
  fs.writeFileSync(path.join(f.keys, 'newmuse-public-keys.json'),
    JSON.stringify({ ...selfPub, x25519: peerPub.x25519 }));
  r = run(base(f));
  assert.strictEqual(r.status, 1, r.out);
  assert.match(r.out, /FAIL 自己私钥与 public-keys\.json 配对 \(x25519\)/);
  fs.writeFileSync(path.join(f.keys, 'newmuse-public-keys.json'),
    JSON.stringify(selfPub));
  // garbage private key
  fs.writeFileSync(path.join(f.keys, 'newmuse-x25519-private.pem'),
    'garbage SECRETKEY', { mode: 0o600 });
  r = run(base(f));
  assert.strictEqual(r.status, 1, r.out);
  assert.match(r.out, /FAIL 自己私钥可解析 \(x25519\)/);
  assert.ok(!r.out.includes('SECRETKEY'), r.out);
});

check('G46 queue/dedup/visibility read-only: corrupt FAILs, files untouched', () => {
  const f = fixture();
  const qfile = path.join(f.dir, 'queue.json');
  const dfile = path.join(f.dir, 'dedup.json');
  const vfile = path.join(f.dir, 'visibility.json');
  fs.writeFileSync(qfile, '{broken QUEUESECRET');
  fs.writeFileSync(dfile, '{broken DEDUPSECRET');
  fs.writeFileSync(vfile, JSON.stringify({ peers: ['miumiu'] }));
  let r = run(base(f));
  assert.strictEqual(r.status, 1, r.out);
  assert.match(r.out, /FAIL offline queue opens/);
  assert.match(r.out, /FAIL dedup persistence opens/);
  assert.match(r.out, /FAIL visibility 状态文件可解析/);
  assert.ok(!r.out.includes('QUEUESECRET') && !r.out.includes('DEDUPSECRET'), r.out);
  // read-only: no quarantine rename, no lock files, contents intact
  assert.strictEqual(fs.readFileSync(qfile, 'utf8'), '{broken QUEUESECRET');
  assert.strictEqual(fs.readFileSync(dfile, 'utf8'), '{broken DEDUPSECRET');
  assert.deepStrictEqual(fs.readdirSync(f.dir)
    .filter((x) => x.includes('.corrupt.') || x.endsWith('.lock')), []);
  // visibility peers values must be strict booleans
  fs.writeFileSync(vfile, JSON.stringify({ peers: { miumiu: 'false' } }));
  r = run(base(f));
  assert.match(r.out, /FAIL visibility 状态文件可解析/);
  fs.writeFileSync(vfile, JSON.stringify({ peers: { miumiu: false } }));
  fs.writeFileSync(qfile, JSON.stringify({ version: 1, items: [], dead: [] }));
  fs.writeFileSync(dfile, JSON.stringify([['id-1', Date.now()]]));
  fs.chmodSync(qfile, 0o600); fs.chmodSync(dfile, 0o600);
  r = run(base(f));
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /offline queue opens \(0 queued, 0 dead\)/);
  assert.match(r.out, /dedup persistence opens \(1 ids remembered\)/);
});

check('G46 echo injection: forged ok lines and shell hints neutralised', () => {
  const f = fixture();
  const r = run({ ...base(f), MB_ROOM: 'muc-3\nok forged-line',
    MB_MEMBERS: 'newmuse,miumiu',
    MB_INBOX: path.join(f.dir, 'no dir;echo pwned') });
  assert.ok(!r.out.split('\n').some((l) => l.startsWith('ok forged')),
    r.out);
  assert.match(r.out, /mkdir -p '/);
  assert.ok(r.out.includes("'"+path.join(f.dir, 'no dir;echo pwned')+"'"),
    r.out);
  // malformed daemon snapshot: 状态异常, never 在跑/未跑, no echo
  const { spawn } = require('child_process');
  for (const reply of [
      JSON.stringify({ ok: true, connected: 'yes\nok forged-daemon',
        queueRemaining: 0, group: null, health: null,
        supervisor: null, presence: null }),
      'not-json SECRETREPLY']) {
    const sock = path.join(f.dir, 'fake.sock');
    const srv = path.join(f.dir, 'fake-daemon.js');
    fs.writeFileSync(srv, "const net=require('net');" +
      'net.createServer((c)=>{c.on("data",()=>c.end(' +
      'process.env.FAKE_REPLY+"\\n"))}).listen(process.env.FAKE_SOCK);');
    const child = spawn(process.execPath, [srv],
      { env: { ...process.env, FAKE_SOCK: sock, FAKE_REPLY: reply },
        stdio: 'ignore' });
    try {
      const deadline = Date.now() + 5000;
      while (!fs.existsSync(sock) && Date.now() < deadline)
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      const r2 = run({ ...base(f), MB_DAEMON_SOCKET: sock });
      assert.match(r2.out, /warn daemon 状态异常/, r2.out);
      assert.ok(!r2.out.includes('daemon 在跑'), r2.out);
      assert.ok(!r2.out.includes('daemon 未跑'), r2.out);
      assert.ok(!r2.out.split('\n')
        .some((l) => l.startsWith('ok forged')), r2.out);
      assert.ok(!r2.out.includes('SECRETREPLY'), r2.out);
    } finally { child.kill(); fs.rmSync(sock, { force: true }); }
  }
});

check('G58 connected=false warns; rewrapped PEM still pairs', () => {
  const f = fixture();
  // Rewrap own public PEMs at 32 cols: same key, must still pair.
  const pubFile = path.join(f.keys, 'newmuse-public-keys.json');
  const pub = JSON.parse(fs.readFileSync(pubFile, 'utf8'));
  for (const k of ['x25519', 'ed25519']) {
    const body = pub[k].split('\n').filter(l => l && !l.includes('---'))
      .join('');
    pub[k] = '-----BEGIN PUBLIC KEY-----\n' +
      body.match(/.{1,32}/g).join('\n') +
      '\n-----END PUBLIC KEY-----\n';
  }
  fs.writeFileSync(pubFile, JSON.stringify(pub));
  const { spawn } = require('child_process');
  const sock = path.join(f.dir, 'fake.sock');
  const srv = path.join(f.dir, 'fake-daemon.js');
  fs.writeFileSync(srv, "const net=require('net');" +
    'net.createServer((c)=>{c.on("data",()=>c.end(' +
    'process.env.FAKE_REPLY+"\\n"))}).listen(process.env.FAKE_SOCK);');
  const reply = JSON.stringify({ ok: true, connected: false,
    queueRemaining: 0, group: null, health: null,
    supervisor: null, presence: null });
  const child = spawn(process.execPath, [srv],
    { env: { ...process.env, FAKE_SOCK: sock, FAKE_REPLY: reply },
      stdio: 'ignore' });
  try {
    const deadline = Date.now() + 5000;
    while (!fs.existsSync(sock) && Date.now() < deadline)
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
    const r = run({ ...base(f), MB_DAEMON_SOCKET: sock });
    assert.strictEqual(r.status, 0, r.out); // warn, never FAIL
    assert.match(r.out, /warn daemon 未连接 broker/, r.out);
    assert.match(r.out, /ok\s+自己私钥与 public-keys\.json 配对 \(x25519\)/,
      r.out);
    assert.match(r.out, /ok\s+自己私钥与 public-keys\.json 配对 \(ed25519\)/,
      r.out);
  } finally { child.kill(); }
});

check('proxy stale vs broker unreachable classification, value never echoed', () => {
  const f = fixture();
  const pr = require('./proxy-refresh');
  const proxyFile = path.join(f.dir, 'proxy.env');
  fs.writeFileSync(proxyFile,
    'HTTPS_PROXY=http://127.0.0.1:2222\nNODE_USE_ENV_PROXY=1\n',
    { mode: 0o600 });
  const freshHash = pr.readProxyEnvFile(proxyFile).hash;
  const staleHash = pr.proxyHash({ proxy: 'http://127.0.0.1:1111',
    nodeUseEnvProxy: '1' });
  const { spawn } = require('child_process');
  const runWithDaemon = (hash) => {
    const sock = path.join(f.dir, 'fake-' + hash.slice(0, 8) + '.sock');
    const srv = path.join(f.dir, 'fake-daemon.js');
    fs.writeFileSync(srv, "const net=require('net');" +
      'net.createServer((c)=>{c.on("data",()=>c.end(' +
      'process.env.FAKE_REPLY+"\\n"))}).listen(process.env.FAKE_SOCK);');
    const reply = JSON.stringify({ ok: true, connected: false,
      queueRemaining: 0, group: null,
      health: { brokerConnected: false, subscribed: false,
        degradedReason: 'broker-disconnected', disconnectCount: 1,
        proxyHash: hash },
      proxy: { hash, mtimeMs: 123 }, supervisor: null,
      presence: null });
    const child = spawn(process.execPath, [srv],
      { env: { ...process.env, FAKE_SOCK: sock, FAKE_REPLY: reply },
        stdio: 'ignore' });
    try {
      const deadline = Date.now() + 5000;
      while (!fs.existsSync(sock) && Date.now() < deadline)
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      return run({ ...base(f), MB_DAEMON_SOCKET: sock,
        MB_PROXY_ENV: proxyFile });
    } finally { child.kill(); fs.rmSync(sock, { force: true }); }
  };
  // daemon recorded the stale proxy, file has rotated: 代理过期
  let r = runWithDaemon(staleHash);
  assert.strictEqual(r.status, 0, r.out); // warn, never FAIL
  assert.match(r.out, /warn 代理过期/, r.out);
  assert.match(r.out, /warn daemon 未连接 broker.*分类=代理过期/, r.out);
  assert.ok(!r.out.includes('127.0.0.1:2222'), r.out);
  assert.ok(!r.out.includes(staleHash), r.out);
  // daemon record matches the file: no stale warn, broker 不可达
  r = runWithDaemon(freshHash);
  assert.strictEqual(r.status, 0, r.out);
  assert.doesNotMatch(r.out, /warn 代理过期/, r.out);
  assert.match(r.out, /ok\s+代理与 daemon 记录一致/, r.out);
  assert.match(r.out, /warn daemon 未连接 broker.*分类=broker 不可达/,
    r.out);
});

check('doctor: static proxy residue + daemon source核对, no value echoed', () => {
  const f = fixture();
  const pr = require('./proxy-refresh');
  const proxyFile = path.join(f.dir, 'proxy.env');
  fs.writeFileSync(proxyFile,
    'HTTPS_PROXY=http://127.0.0.1:2222\nNODE_USE_ENV_PROXY=1\n',
    { mode: 0o600 });
  const freshHash = pr.readProxyEnvFile(proxyFile).hash;
  const { spawn } = require('child_process');
  const runWithDaemon = (source) => {
    const sock = path.join(f.dir, 'fake-src-' + source + '.sock');
    const srv = path.join(f.dir, 'fake-daemon.js');
    fs.writeFileSync(srv, "const net=require('net');" +
      'net.createServer((c)=>{c.on("data",()=>c.end(' +
      'process.env.FAKE_REPLY+"\\n"))}).listen(process.env.FAKE_SOCK);');
    const reply = JSON.stringify({ ok: true, connected: true,
      queueRemaining: 0, group: null,
      health: { brokerConnected: true, subscribed: true,
        disconnectCount: 0, proxyHash: freshHash,
        proxySource: source },
      proxy: { hash: freshHash, mtimeMs: 123, source },
      supervisor: null, presence: null });
    const child = spawn(process.execPath, [srv],
      { env: { ...process.env, FAKE_SOCK: sock, FAKE_REPLY: reply },
        stdio: 'ignore' });
    try {
      const deadline = Date.now() + 5000;
      while (!fs.existsSync(sock) && Date.now() < deadline)
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      // env still carries the stale static copy (unit residue)
      return run({ ...base(f), MB_DAEMON_SOCKET: sock,
        MB_PROXY_ENV: proxyFile,
        HTTPS_PROXY: 'http://127.0.0.1:1111',
        NODE_USE_ENV_PROXY: '1' });
    } finally { child.kill(); fs.rmSync(sock, { force: true }); }
  };
  // daemon took proxy.env, env residue remains: warn to delete it
  let r = runWithDaemon('proxy.env');
  assert.strictEqual(r.status, 0, r.out); // warn, never FAIL
  assert.match(r.out, /warn 静态代理残留/, r.out);
  assert.match(r.out, /ok\s+代理来源 proxySource=proxy\.env/, r.out);
  assert.ok(!r.out.includes('127.0.0.1:1111') &&
    !r.out.includes('127.0.0.1:2222'), r.out);
  // daemon booted from env although proxy.env has a key (hash
  // coincidentally equal): source mismatch is still named
  r = runWithDaemon('env');
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn 静态代理残留/, r.out);
  assert.match(r.out, /warn 代理来源不一致.*daemon 来源=env/, r.out);
  assert.ok(!r.out.includes('127.0.0.1'), r.out);
});

check('companion sources: missing/non-canonical/ExecStart warn, canonical ok', () => {
  const f = fixture();
  const missing = path.join(f.dir, 'muc-online-check.timer');
  let r = run({ ...base(f), MB_COMPANION_UNIT_SOURCES: missing });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn companion 源不存在/, r.out);
  const svc = path.join(f.dir, 'muc-online-check.service');
  fs.writeFileSync(svc, '[Service]\nType=oneshot\nExecStart=/bin/bash /nonexistent/check.sh\n');
  r = run({ ...base(f), MB_COMPANION_UNIT_SOURCES: svc });
  assert.match(r.out, /warn companion 源不在规范位置/, r.out);
  assert.match(r.out, /warn companion ExecStart 不可达/, r.out);
  assert.doesNotMatch(r.out, /未知环境变量 MB_COMPANION_UNIT_SOURCES/, r.out);
});

check('companion hook-not-triggered: no timer / not installed warn, installed ok', () => {
  const f = fixture();
  const persist = path.join(f.dir, 'persist'); fs.mkdirSync(persist);
  const unitDir = path.join(f.dir, 'units'); fs.mkdirSync(unitDir);
  const timer = path.join(persist, 'muc-online-check.timer');
  const svc = path.join(persist, 'muc-online-check.service');
  fs.writeFileSync(timer, '[Timer]\nOnUnitActiveSec=30s\n');
  fs.writeFileSync(svc, '[Service]\nType=oneshot\nExecStart=/bin/true\n');
  const unitFile = path.join(unitDir, 'muc-daemon.service');
  // service-only list: no periodic trigger source at all
  let r = run({ ...base(f), MB_COMPANION_UNIT_SOURCES: svc,
    MB_UNIT_FILE: unitFile });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn companion 无 timer 触发源/, r.out);
  // sources exist, installed copies absent (host replacement wiped
  // them, hook not yet triggered): named, warn-only, no self-heal claim
  r = run({ ...base(f),
    MB_COMPANION_UNIT_SOURCES: timer + ':' + svc,
    MB_UNIT_FILE: unitFile });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out,
    /warn companion 未安装\/hook 未触发 \(muc-online-check\.timer\)/, r.out);
  assert.match(r.out,
    /warn companion 未安装\/hook 未触发 \(muc-online-check\.service\)/, r.out);
  assert.doesNotMatch(r.out, /companion 无 timer 触发源/, r.out);
  // installed copies present: ok lines, no hook warn
  fs.copyFileSync(timer, path.join(unitDir, 'muc-online-check.timer'));
  fs.copyFileSync(svc, path.join(unitDir, 'muc-online-check.service'));
  r = run({ ...base(f),
    MB_COMPANION_UNIT_SOURCES: timer + ':' + svc,
    MB_UNIT_FILE: unitFile });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /ok\s+companion 已安装 muc-online-check\.timer/, r.out);
  assert.doesNotMatch(r.out, /hook 未触发/, r.out);
  // MB_UNIT_FILE unset: installed state unknowable, not guessed
  r = run({ ...base(f),
    MB_COMPANION_UNIT_SOURCES: timer + ':' + svc, MB_UNIT_FILE: '' });
  assert.doesNotMatch(r.out, /hook 未触发/, r.out);
  assert.doesNotMatch(r.out, /companion 已安装/, r.out);
});

check('doctor: deployed drift warn when daemon codeVersion lags repo', () => {
  const f = fixture();
  const repoVer = c.createHash('sha256')
    .update(fs.readFileSync(path.join(__dirname, 'daemon.js')))
    .digest('hex').slice(0, 12);
  const { spawn } = require('child_process');
  const runWithDaemon = (codeVersion, tag) => {
    const sock = path.join(f.dir, 'fake-drift-' + tag + '.sock');
    const srv = path.join(f.dir, 'fake-daemon.js');
    fs.writeFileSync(srv, "const net=require('net');" +
      'net.createServer((c)=>{c.on("data",()=>c.end(' +
      'process.env.FAKE_REPLY+"\\n"))}).listen(process.env.FAKE_SOCK);');
    const reply = JSON.stringify({ ok: true, connected: true,
      queueRemaining: 0, group: null, codeVersion,
      health: { brokerConnected: true, subscribed: true,
        disconnectCount: 0 },
      proxy: null, supervisor: null, presence: null });
    const child = spawn(process.execPath, [srv],
      { env: { ...process.env, FAKE_SOCK: sock, FAKE_REPLY: reply },
        stdio: 'ignore' });
    try {
      const deadline = Date.now() + 5000;
      while (!fs.existsSync(sock) && Date.now() < deadline)
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      return run({ ...base(f), MB_DAEMON_SOCKET: sock });
    } finally { child.kill(); fs.rmSync(sock, { force: true }); }
  };
  let r = runWithDaemon('000000000000', 'stale');
  assert.strictEqual(r.status, 0, r.out); // warn, never FAIL
  assert.match(r.out, /warn deployed-stale/, r.out);
  assert.ok(!r.out.includes(repoVer), r.out); // hash never echoed
  r = runWithDaemon(repoVer, 'fresh');
  assert.strictEqual(r.status, 0, r.out);
  assert.doesNotMatch(r.out, /deployed-stale/, r.out);
  assert.match(r.out, /ok\s+daemon 代码与仓库一致/, r.out);
  // old daemon without codeVersion: no verdict either way
  r = runWithDaemon(undefined, 'old');
  assert.doesNotMatch(r.out, /deployed-stale|daemon 代码与仓库一致/, r.out);
});

check('doctor: module drift warns, fresh ok, hash not echoed', () => {
  const f = fixture();
  const repoModules = require('./code-version').modulesVersion();
  const { spawn } = require('child_process');
  const runWithDaemon = (fields, tag) => {
    const sock = path.join(f.dir, 'fake-mod-' + tag + '.sock');
    const srv = path.join(f.dir, 'fake-daemon.js');
    fs.writeFileSync(srv, "const net=require('net');" +
      'net.createServer((c)=>{c.on("data",()=>c.end(' +
      'process.env.FAKE_REPLY+"\\n"))}).listen(process.env.FAKE_SOCK);');
    const reply = JSON.stringify({ ok: true, connected: true,
      queueRemaining: 0, group: null, ...fields,
      health: { brokerConnected: true, subscribed: true,
        disconnectCount: 0 },
      proxy: null, supervisor: null, presence: null });
    const child = spawn(process.execPath, [srv],
      { env: { ...process.env, FAKE_SOCK: sock, FAKE_REPLY: reply },
        stdio: 'ignore' });
    try {
      const deadline = Date.now() + 5000;
      while (!fs.existsSync(sock) && Date.now() < deadline)
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      return run({ ...base(f), MB_DAEMON_SOCKET: sock });
    } finally { child.kill(); fs.rmSync(sock, { force: true }); }
  };
  // stale modules warn even when daemon.js itself matches
  const repoDaemon = c.createHash('sha256')
    .update(fs.readFileSync(path.join(__dirname, 'daemon.js')))
    .digest('hex').slice(0, 12);
  let r = runWithDaemon(
    { codeVersion: repoDaemon, modulesVersion: '000000000000' }, 'stale');
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn deployed-stale/, r.out);
  assert.ok(!r.out.includes(repoModules), r.out);
  r = runWithDaemon({ modulesVersion: repoModules }, 'fresh');
  assert.strictEqual(r.status, 0, r.out);
  assert.doesNotMatch(r.out, /deployed-stale/, r.out);
  assert.match(r.out, /ok\s+daemon 代码与仓库一致/, r.out);
  // malformed modulesVersion: no crash, falls back to codeVersion
  r = runWithDaemon(
    { codeVersion: repoDaemon, modulesVersion: 42 }, 'badtype');
  assert.doesNotMatch(r.out, /daemon 状态异常|deployed-stale/, r.out);
});

check('doctor: restart-readiness weak on old proxy.env, none silent', () => {
  const f = fixture();
  const pr = require('./proxy-refresh');
  const proxyFile = path.join(f.dir, 'proxy.env');
  fs.writeFileSync(proxyFile,
    'HTTPS_PROXY=http://127.0.0.1:2222\nNODE_USE_ENV_PROXY=1\n',
    { mode: 0o600 });
  const old = new Date(Date.now() - 11 * 60000);
  fs.utimesSync(proxyFile, old, old);
  const freshHash = pr.readProxyEnvFile(proxyFile).hash;
  const { spawn } = require('child_process');
  const runWithDaemon = (source, hash, extra) => {
    const sock = path.join(f.dir, 'fake-rr-' + source + '.sock');
    const srv = path.join(f.dir, 'fake-daemon.js');
    fs.writeFileSync(srv, "const net=require('net');" +
      'net.createServer((c)=>{c.on("data",()=>c.end(' +
      'process.env.FAKE_REPLY+"\\n"))}).listen(process.env.FAKE_SOCK);');
    const reply = JSON.stringify({ ok: true, connected: true,
      queueRemaining: 0, group: null,
      health: { brokerConnected: true, subscribed: true,
        disconnectCount: 0, proxyHash: hash, proxySource: source },
      proxy: { hash, mtimeMs: 123, source },
      supervisor: null, presence: null });
    const child = spawn(process.execPath, [srv],
      { env: { ...process.env, FAKE_SOCK: sock, FAKE_REPLY: reply },
        stdio: 'ignore' });
    try {
      const deadline = Date.now() + 5000;
      while (!fs.existsSync(sock) && Date.now() < deadline)
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      return run({ ...base(f), MB_DAEMON_SOCKET: sock,
        MB_PROXY_ENV: proxyFile, ...(extra || {}) });
    } finally { child.kill(); fs.rmSync(sock, { force: true }); }
  };
  // hash matches but file 11min old: weak warn, never FAIL
  let r = runWithDaemon('proxy.env', freshHash);
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn restart-readiness 弱警告/, r.out);
  assert.ok(!r.out.includes('127.0.0.1'), r.out);
  // hash mismatch: strong warn, reason named, refresh loop hint
  r = runWithDaemon('proxy.env', 'deadbeef');
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn restart-readiness 强警告/, r.out);
  assert.match(r.out, /hash 不一致/, r.out);
  assert.match(r.out, /guardian 刷新环在跑/, r.out);
  // session-bound hash mismatch: still strong, but no refresh
  // loop exists on that seat — text must not send the operator
  // to check/wait for one
  r = runWithDaemon('proxy.env', 'deadbeef', { MB_SESSION_BOUND: '1' });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn restart-readiness 强警告/, r.out);
  assert.match(r.out, /session-bound 席无 guardian 刷新环/, r.out);
  assert.ok(!r.out.includes('guardian 刷新环在跑'), r.out);
  assert.ok(!r.out.includes('断连至下次 proxy.env 刷新'), r.out);
  // session-bound seat: old age is info/ok, not weak warn
  r = runWithDaemon('proxy.env', freshHash, { MB_SESSION_BOUND: '1' });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /ok\s+restart-readiness（session-bound/, r.out);
  assert.ok(!r.out.includes('warn restart-readiness 弱警告'), r.out);
  assert.ok(!r.out.includes('未知环境变量 MB_SESSION_BOUND'), r.out);
  // proxy.env gone under a proxy.env daemon: strong, losing the
  // proxy (not switching to a file value) is the named risk
  r = runWithDaemon('proxy.env', freshHash,
    { MB_PROXY_ENV: path.join(f.dir, 'gone-proxy.env') });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn restart-readiness 强警告/, r.out);
  assert.match(r.out, /失去当前代理/, r.out);
  // MB_SESSION_BOUND=yes does not count as session-bound
  r = runWithDaemon('proxy.env', freshHash, { MB_SESSION_BOUND: 'yes' });
  assert.strictEqual(r.status, 0, r.out);
  assert.match(r.out, /warn restart-readiness 弱警告/, r.out);
});



check('offline triage evidence line is not truncated by map index', () => {
  const f = fixture();
  const { spawn } = require('child_process');
  const sock = path.join(f.dir, 'fake-triage.sock');
  const srv = path.join(f.dir, 'fake-daemon.js');
  fs.writeFileSync(srv, "const net=require('net');" +
    'net.createServer((c)=>{c.on("data",()=>c.end(' +
    'process.env.FAKE_REPLY+"\\n"))}).listen(process.env.FAKE_SOCK);');
  const lastSeen = new Date(Date.now() - 12 * 60000).toISOString();
  const reply = JSON.stringify({ ok: true, connected: true,
    queueRemaining: 0, group: null, health: null, supervisor: null,
    presence: [{ id: 'taotao', presence: 'offline', stale: true,
      lastSeen, lastSeenAgeMs: 12 * 60000,
      supervisorStale: true, guardianSource: 'systemd-system' },
      { id: 'xiaorunrun', presence: 'unknown', stale: true,
        degradedReason: 'lwt-received', lastSeen: null,
        lastSeenAgeMs: null, lwtReceivedAt: lastSeen,
        supervisorStale: false, guardianSource: 'manual' },
      { id: 'owner', presence: 'unknown', stale: true,
        lastSeen: null, lastSeenAgeMs: null }] });
  const child = spawn(process.execPath, [srv],
    { env: { ...process.env, FAKE_SOCK: sock, FAKE_REPLY: reply },
      stdio: 'ignore' });
  try {
    const deadline = Date.now() + 5000;
    while (!fs.existsSync(sock) && Date.now() < deadline)
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
    const r = run({ ...base(f), MB_DAEMON_SOCKET: sock });
    assert.strictEqual(r.status, 0, r.out); // warn, never FAIL
    assert.match(r.out, /warn 成员离线分诊 taotao/, r.out);
    assert.match(r.out, /判据: presence=offline, stale=true, lastSeen=/, r.out);
    assert.match(r.out, /supervisorStale=true, guardianSource=systemd-system/, r.out);
    assert.ok(!r.out.includes('判据: …'), r.out);
    // LWT-only unknown (lastSeen=null) still triaged; owner unknown skipped.
    assert.match(r.out, /warn 成员离线分诊 xiaorunrun/, r.out);
    assert.match(r.out, /lastSeen未知/, r.out);
    assert.ok(!r.out.includes('成员离线分诊 owner'), r.out);
  } finally { child.kill(); fs.rmSync(sock, { force: true }); }
});

console.log(`doctor-test: ${n} passed`);
