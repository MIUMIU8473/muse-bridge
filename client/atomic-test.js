'use strict';
// Tests for client/atomic.js exclusive tmp creation.
const assert = require('assert'), fs = require('fs'),
  os = require('os'), path = require('path');
const { writeTmpExclusive, openTmpExclusive,
  writeTmpExclusiveDurable, writeExclusiveDurable, warnUnlink } =
  require('./atomic');
let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-atomic-'));

check('wx: pre-planted symlink at predicted tmp name not followed', () => {
  const file = path.join(dir, 'state.json');
  const victim = path.join(dir, 'victim.txt');
  fs.writeFileSync(victim, 'original');
  fs.symlinkSync(victim, file + '.tmp-' + process.pid);
  const tmp = writeTmpExclusive(file, 'DATA', 0o600);
  assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'original');
  assert.strictEqual(fs.readFileSync(tmp, 'utf8'), 'DATA');
  assert.strictEqual(fs.statSync(tmp).mode & 0o777, 0o600);
  fs.unlinkSync(tmp);
});

check('EEXIST retries with fresh name, bounded then throws', () => {
  const file = path.join(dir, 'retry.json');
  const realWrite = fs.writeFileSync;
  let calls = 0;
  fs.writeFileSync = (p, ...a) => {
    calls++;
    if (calls <= 2)
      throw Object.assign(new Error('exists'), { code: 'EEXIST' });
    return realWrite(p, ...a);
  };
  try {
    const tmp = writeTmpExclusive(file, 'X', 0o600);
    assert.strictEqual(calls, 3, 'two collisions then success');
    fs.unlinkSync(tmp);
    calls = 0;
    fs.writeFileSync = () => {
      calls++;
      throw Object.assign(new Error('exists'), { code: 'EEXIST' });
    };
    assert.throws(() => writeTmpExclusive(file, 'X', 0o600),
      (e) => e.code === 'EEXIST');
    assert.strictEqual(calls, 3, 'bounded at 3 attempts');
  } finally { fs.writeFileSync = realWrite; }
});

check('openTmpExclusive: exclusive fd, EEXIST retry', () => {
  const file = path.join(dir, 'queue.json');
  const { tmp, fd } = openTmpExclusive(file, 0o600);
  fs.writeSync(fd, 'Q');
  fs.closeSync(fd);
  assert.strictEqual(fs.readFileSync(tmp, 'utf8'), 'Q');
  assert.strictEqual(fs.statSync(tmp).mode & 0o777, 0o600);
  fs.unlinkSync(tmp);
});

check('durable: fsync failure removes tmp and throws', () => {
  const file = path.join(dir, 'ring.json');
  const realFsync = fs.fsyncSync;
  fs.fsyncSync = () => { throw Object.assign(
    new Error('simulated fsync failure'), { code: 'EIO' }); };
  try {
    assert.throws(() => writeTmpExclusiveDurable(file, 'KEY', 0o600),
      /simulated fsync failure/);
  } finally { fs.fsyncSync = realFsync; }
  const leftovers = fs.readdirSync(dir)
    .filter((n) => n.startsWith('ring.json.tmp-'));
  assert.deepStrictEqual(leftovers, [], 'no tmp with key material left');
  const tmp = writeTmpExclusiveDurable(file, 'KEY', 0o600);
  assert.strictEqual(fs.readFileSync(tmp, 'utf8'), 'KEY');
  fs.unlinkSync(tmp);
});

check('exclusive durable: fsync failure removes partial, EEXIST keeps old', () => {
  const file = path.join(dir, 'inbox-msg.txt');
  const realFsync = fs.fsyncSync;
  fs.fsyncSync = () => { throw Object.assign(
    new Error('simulated fsync failure'), { code: 'EIO' }); };
  try {
    assert.throws(() => writeExclusiveDurable(file, 'PLAIN', 0o600),
      /simulated fsync failure/);
  } finally { fs.fsyncSync = realFsync; }
  assert.strictEqual(fs.existsSync(file), false, 'no partial inbox file');
  writeExclusiveDurable(file, 'PLAIN', 0o600);
  assert.strictEqual(fs.readFileSync(file, 'utf8'), 'PLAIN');
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
  assert.throws(() => writeExclusiveDurable(file, 'OTHER', 0o600),
    (e) => e.code === 'EEXIST');
  assert.strictEqual(fs.readFileSync(file, 'utf8'), 'PLAIN');
});

check('durable close failure after fsync keeps complete file, no 2nd close', () => {
  const realClose = fs.closeSync;
  for (const [name, write] of [
    ['inbox-close.txt', (f) => writeExclusiveDurable(f, 'PLAIN', 0o600)],
    ['ring-close.json', (f) => writeTmpExclusiveDurable(f, 'KEY', 0o600)],
  ]) {
    const file = path.join(dir, name);
    let closes = 0;
    fs.closeSync = (fd) => { closes++; realClose(fd);
      throw Object.assign(new Error('simulated close failure'),
        { code: 'EIO' }); };
    let out;
    try { out = write(file); } finally { fs.closeSync = realClose; }
    assert.strictEqual(closes, 1, 'exactly one close attempt');
    assert.strictEqual(fs.readFileSync(out, 'utf8'),
      name.startsWith('inbox') ? 'PLAIN' : 'KEY');
    fs.unlinkSync(out);
  }
});

check('warnUnlink: ENOENT silent, other warns path+code only', () => {
  const lines = [];
  const log = (s) => lines.push(s);
  warnUnlink('/x/tmp', { code: 'ENOENT', message: 'gone' }, 'tmp 文件', log);
  assert.deepStrictEqual(lines, []);
  warnUnlink('/x/tmp', { code: 'EPERM', message: 'nope SECRET' },
    'tmp 文件', log);
  assert.strictEqual(lines.length, 1);
  assert.ok(lines[0].includes('/x/tmp') && lines[0].includes('EPERM'),
    lines[0]);
  assert.ok(!lines[0].includes('SECRET'), lines[0]);
});

check('durable cleanup unlink failure warns, original error throws', () => {
  const lines = [], realErr = console.error;
  const realFsync = fs.fsyncSync, realUnlink = fs.unlinkSync;
  console.error = (m) => lines.push(String(m));
  fs.fsyncSync = () => { throw Object.assign(
    new Error('simulated fsync failure'), { code: 'EIO' }); };
  fs.unlinkSync = () => { throw Object.assign(
    new Error('operation not permitted'), { code: 'EPERM' }); };
  try {
    assert.throws(() => writeTmpExclusiveDurable(
      path.join(dir, 'unlink-tmp.json'), 'KEY', 0o600),
      /simulated fsync failure/);
    assert.throws(() => writeExclusiveDurable(
      path.join(dir, 'unlink-partial.json'), 'PLAIN', 0o600),
      /simulated fsync failure/);
  } finally {
    console.error = realErr; fs.fsyncSync = realFsync;
    fs.unlinkSync = realUnlink;
  }
  assert.strictEqual(lines.length, 2);
  assert.ok(lines[0].includes('tmp 文件 unlink 失败') &&
    lines[0].includes('EPERM'), lines[0]);
  assert.ok(lines[1].includes('partial 文件 unlink 失败') &&
    lines[1].includes('EPERM'), lines[1]);
  assert.ok(!lines.join(' ').includes('KEY'), lines);
});

check('G25 guards: attempts/file/data/mode/warnUnlink log', () => {
  const file = path.join(dir, 'guard.json');
  // attempts 0/NaN used to throw undefined; now default 3.
  const tmp = writeTmpExclusive(file, 'X', 0o600, 0);
  fs.unlinkSync(tmp);
  const tmp2 = writeTmpExclusive(file, 'X', 0o600, NaN);
  fs.unlinkSync(tmp2);
  // attempts clamped to 10.
  const realWrite = fs.writeFileSync; let calls = 0;
  fs.writeFileSync = () => { calls++;
    throw Object.assign(new Error('exists'), { code: 'EEXIST' }); };
  try {
    assert.throws(() => writeTmpExclusive(file, 'X', 0o600, 999),
      (e) => e.code === 'EEXIST');
    assert.strictEqual(calls, 10, 'attempts clamped to 10');
  } finally { fs.writeFileSync = realWrite; }
  assert.throws(() => writeTmpExclusive(42, 'X'), TypeError);
  assert.throws(() => writeTmpExclusive('', 'X'), TypeError);
  assert.throws(() => writeTmpExclusive(file, 42), TypeError);
  assert.throws(() => writeTmpExclusive(file, null), TypeError);
  assert.throws(() => writeTmpExclusive(file, 'X', 0o1000), TypeError);
  assert.throws(() => writeTmpExclusive(file, 'X', -1), TypeError);
  assert.throws(() => writeTmpExclusive(file, 'X', 1.5), TypeError);
  assert.throws(() => openTmpExclusive(file, '600'), TypeError);
  assert.throws(() => writeExclusiveDurable(file, {}), TypeError);
  assert.throws(() => writeTmpExclusiveDurable(file, 'X', NaN), TypeError);
  // Buffer/Uint8Array data still accepted.
  const tmp3 = writeTmpExclusive(file, Buffer.from('B'), 0o600);
  assert.strictEqual(fs.readFileSync(tmp3, 'utf8'), 'B');
  fs.unlinkSync(tmp3);
  // warnUnlink: non-function log falls back, throwing log swallowed.
  const lines = [], realErr = console.error;
  console.error = (m) => lines.push(String(m));
  try {
    warnUnlink('/x/tmp', { code: 'EPERM' }, 'tmp 文件', 'not-a-fn');
  } finally { console.error = realErr; }
  assert.strictEqual(lines.length, 1);
  warnUnlink('/x/tmp', { code: 'EPERM' }, 'tmp 文件',
    () => { throw new Error('log boom'); }); // must not throw
});

check('G33 warnUnlink getter/Symbol guards', () => {
  const boom = () => { throw new Error('SECRET'); };
  const lines = [];
  warnUnlink('/x/tmp', Object.defineProperty({}, 'code', { get: boom }),
    'tmp 文件', (m) => lines.push(m)); // must not throw
  assert.strictEqual(lines.length, 1);
  assert.ok(lines[0].includes('unknown') && !lines[0].includes('SECRET'), lines[0]);
  warnUnlink(Symbol('f'), { code: 'EPERM' }, Symbol('l'),
    (m) => lines.push(m));
  assert.ok(lines[1].includes('<path>'), lines[1]);
  warnUnlink('/x', { code: 'ENOENT' }, 'l', (m) => lines.push(m));
  assert.strictEqual(lines.length, 2, 'ENOENT still silent');
});

fs.rmSync(dir, { recursive: true, force: true });
console.log(`atomic-test: ${passed} passed`);
