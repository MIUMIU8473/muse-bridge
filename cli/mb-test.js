// Tests for cli/mb.js writeFileAtomic (private-key/config writes).
// Run: node cli/mb-test.js
const assert = require('assert/strict');
const fs = require('fs'), os = require('os'), path = require('path');
const { writeFileAtomic, parseArgs } = require('./mb');
const { spawnSync } = require('child_process');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-cli-'));
let passed = 0;
function check(name, fn) {
  try { fn(); passed++; console.log('ok - ' + name); }
  catch (e) { console.error('not ok - ' + name); throw e; }
}

try {
  check('pre-planted symlink at predictable tmp name is not followed', () => {
    const file = path.join(dir, 'a-x25519-private.pem');
    const victim = path.join(dir, 'victim.txt');
    fs.writeFileSync(victim, 'original\n');
    // Old predictable tmp name, pre-planted as a symlink to victim.
    fs.symlinkSync(victim, file + '.tmp-' + process.pid);
    writeFileAtomic(file, 'PRIVATE\n', 0o600);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'original\n',
      'symlink target untouched');
    assert.equal(fs.readFileSync(file, 'utf8'), 'PRIVATE\n');
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    assert.ok(!fs.lstatSync(file).isSymbolicLink());
  });

  check('chmod failure throws before rename, old file untouched', () => {
    const file = path.join(dir, 'b-ed25519-private.pem');
    fs.writeFileSync(file, 'OLD\n', { mode: 0o600 });
    const lines = [], realChmod = fs.chmodSync, realErr = console.error;
    fs.chmodSync = () => { throw Object.assign(
      new Error('simulated chmod failure'), { code: 'EPERM' }); };
    console.error = (m) => lines.push(String(m));
    try {
      assert.throws(() => writeFileAtomic(file, 'NEW\n', 0o600),
        /simulated chmod failure/);
    } finally { fs.chmodSync = realChmod; console.error = realErr; }
    assert.equal(fs.readFileSync(file, 'utf8'), 'OLD\n', 'old file unchanged');
    assert.equal(lines.length, 1);
    assert.match(lines[0], /chmod 600 失败/);
    assert.ok(lines[0].includes(file), 'log carries path');
    assert.ok(!lines[0].includes('NEW'), 'log carries no content');
    const leftovers = fs.readdirSync(dir)
      .filter((n) => n.startsWith('b-ed25519-private.pem.tmp-'));
    assert.deepEqual(leftovers, [], 'tmp removed, no key material left');
  });

  check('rename failure throws, old file untouched, tmp removed', () => {
    const file = path.join(dir, 'd-x25519-private.pem');
    fs.writeFileSync(file, 'OLD\n', { mode: 0o600 });
    const realRename = fs.renameSync;
    fs.renameSync = () => { throw Object.assign(
      new Error('simulated rename failure'), { code: 'EPERM' }); };
    try {
      assert.throws(() => writeFileAtomic(file, 'NEW\n', 0o600),
        /simulated rename failure/);
    } finally { fs.renameSync = realRename; }
    assert.equal(fs.readFileSync(file, 'utf8'), 'OLD\n', 'old file unchanged');
    const leftovers = fs.readdirSync(dir)
      .filter((n) => n.startsWith('d-x25519-private.pem.tmp-'));
    assert.deepEqual(leftovers, [], 'tmp removed, no key material left');
  });

  check('mode-less write still lands atomically', () => {
    const file = path.join(dir, 'c-public-keys.json');
    writeFileAtomic(file, '{}\n', 0o644);
    assert.equal(fs.readFileSync(file, 'utf8'), '{}\n');
    assert.equal(fs.statSync(file).mode & 0o777, 0o644);
  });
  check('unknown flag fails by name with suggestion, bool/value rules', () => {
    const run = (args) => spawnSync(process.execPath,
      [path.join(__dirname, 'mb.js'), ...args], { encoding: 'utf8' });
    let r = run(['join', '--idd', 'x']);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /unknown flag --idd \(did you mean --id\?\)/);
    r = run(['join', '--id', 'x', '--outt', '/tmp/y']);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /unknown flag --outt \(did you mean --out\?\)/);
    r = run(['list', '--json=true']);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /--json is a boolean flag/);
    r = run(['init', '--id', '--force']);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /missing value for --id/);
    // Free-text values may start with --; = form is the escape hatch.
    assert.deepEqual(parseArgs(['--purpose', '--hello', '--note=--x',
      '--force', '--id=--odd']),
      { purpose: '--hello', note: '--x', force: true, id: '--odd' });
  });
  check('parseArgs/writeFileAtomic direct-call guards (G26)', () => {
    for (const bad of [null, undefined, '--id', 42, [42], ['--id', 42],
                       Array(257).fill('--force')])
      assert.throws(() => parseArgs(bad), TypeError);
    assert.throws(() => parseArgs(['--id=a', '--id=b']), /duplicate flag/);
    assert.throws(() => parseArgs(['--force', '--force']), /duplicate flag/);
    assert.throws(() => parseArgs(['--id=']), /missing value/);
    assert.deepEqual(parseArgs(['--note=']), { note: '' });
    assert.throws(() => parseArgs(['--' + 'x'.repeat(65)]),
      (e) => e instanceof TypeError && !e.message.includes('xxx'));
    assert.throws(() => parseArgs(['--a\u0001b']),
      (e) => e instanceof TypeError && !e.message.includes('\u0001'));
    assert.throws(() => writeFileAtomic(path.join(dir, 'm'), 'x', 'wide'),
      TypeError);
    assert.throws(() => writeFileAtomic(path.join(dir, 'm'), 'x', 0o1000),
      TypeError);
    // CLI still exits 1 with fixed wording, no raw echo.
    const run = (args) => spawnSync(process.execPath,
      [path.join(__dirname, 'mb.js'), ...args], { encoding: 'utf8' });
    let r = run(['init', '--id=a', '--id=b']);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /duplicate flag --id/);
    r = run(['init', '--id', '../evil']);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /invalid agent id/);
    assert.ok(!r.stderr.includes('evil'), r.stderr);
  });
  check('invalid JSON inputs fail fixed wording, no excerpt', () => {
    const run = (args, input) => spawnSync(process.execPath,
      [path.join(__dirname, 'mb.js'), ...args],
      { encoding: 'utf8', input });
    for (const args of [['approve', '--request', '-'],
      ['verify-status', '--store', path.join(dir, 's.json'),
        '--proof', '-']]) {
      const r = run(args, '{pasted-secret');
      assert.equal(r.status, 1, r.stdout + r.stderr);
      assert.match(r.stderr, /is not valid JSON/);
      assert.ok(!r.stderr.includes('pasted-secret'), r.stderr);
    }
    // readJsonFile path: corrupt existing member pub on approve.
    const d2 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-cli-excerpt-'));
    fs.writeFileSync(path.join(d2, 'mua-public-keys.json'),
      '{pasted-secret');
    const r = spawnSync(process.execPath,
      [path.join(__dirname, 'mb.js'), 'list', '--dir', d2],
      { encoding: 'utf8' });
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.ok(!r.stderr.includes('pasted-secret'), r.stderr);
  });
  check('G58 approve roster-first/out guard/per-command flags', () => {
    const run = (args, input) => spawnSync(process.execPath,
      [path.join(__dirname, 'mb.js'), ...args],
      { encoding: 'utf8', input });
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-g58-'));
    assert.equal(run(['init', '--id', 'g58a', '--dir', d]).status, 0);
    // ② --out refuses existing + dangling symlink, --force allows,
    // error echoes no path.
    const out = path.join(d, 'req.json');
    fs.writeFileSync(out, 'keep');
    let r = run(['join', '--id', 'g58a', '--dir', d, '--out', out]);
    assert.equal(r.status, 1); assert.match(r.stderr, /already exists/);
    assert.ok(!r.stderr.includes(out), r.stderr);
    assert.equal(fs.readFileSync(out, 'utf8'), 'keep');
    const dangling = path.join(d, 'dangling.json');
    fs.symlinkSync(path.join(d, 'nope.json'), dangling);
    r = run(['join', '--id', 'g58a', '--dir', d, '--out', dangling]);
    assert.equal(r.status, 1);
    r = run(['join', '--id', 'g58a', '--dir', d, '--out', out,
      '--force']);
    assert.equal(r.status, 0, r.stderr);
    // ③ flag valid elsewhere rejected for this command, name only.
    r = run(['list', '--dir', d, '--force']);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /flag --force is not valid/);
    assert.throws(() => parseArgs(['--json'], 'init'),
      /flag --json is not valid/);
    assert.deepEqual(parseArgs(['--json'], 'list'), { json: true });
    // ① corrupt roster: approve fails, zero mutation (no pub file).
    const members = path.join(d, 'members');
    fs.mkdirSync(members);
    fs.writeFileSync(path.join(members, 'members.json'),
      JSON.stringify({ v: 1, members: [{ id: 42 }] }));
    r = run(['approve', '--request', out, '--dir', members]);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.ok(!fs.existsSync(
      path.join(members, 'g58a-public-keys.json')));
    // Same-key approve repairs a missing roster entry.
    fs.writeFileSync(path.join(members, 'members.json'),
      JSON.stringify({ v: 1, members: [] }));
    assert.equal(run(['approve', '--request', out,
      '--dir', members]).status, 0);
    fs.writeFileSync(path.join(members, 'members.json'),
      JSON.stringify({ v: 1, members: [] }));
    r = run(['approve', '--request', out, '--dir', members]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /roster entry repaired/);
    const roster = JSON.parse(fs.readFileSync(
      path.join(members, 'members.json'), 'utf8'));
    assert.equal(roster.members.length, 1);
    assert.equal(roster.members[0].id, 'g58a');
    // Stale sub-fingerprint with correct combined one also repairs.
    roster.members[0].x25519_fingerprint = 'stale';
    fs.writeFileSync(path.join(members, 'members.json'),
      JSON.stringify(roster));
    r = run(['approve', '--request', out, '--dir', members]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /roster entry repaired/);
    const roster2 = JSON.parse(fs.readFileSync(
      path.join(members, 'members.json'), 'utf8'));
    assert.notEqual(roster2.members[0].x25519_fingerprint, 'stale');
    fs.rmSync(d, { recursive: true, force: true });
  });
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
console.log(`mb-test: all ${passed} tests passed`);
