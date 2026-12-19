// Tests for owner/owner.js keygen exclusive writes.
// Run: node owner/keygen-test.js
const assert = require('assert/strict');
const fs = require('fs'), os = require('os'), path = require('path');
const { keygen } = require('./owner');

let passed = 0;
function check(name, fn) {
  try { fn(); passed++; console.log('ok - ' + name); }
  catch (e) { console.error('not ok - ' + name); throw e; }
}
function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mb-keygen-'));
}

check('keygen writes three files, private keys 0600', () => {
  const dir = tmpDir();
  try {
    const files = keygen(dir, 'owner');
    for (const f of Object.values(files)) assert.ok(fs.existsSync(f), f);
    assert.equal(fs.statSync(files.xPriv).mode & 0o777, 0o600);
    assert.equal(fs.statSync(files.edPriv).mode & 0o777, 0o600);
    const pub = JSON.parse(fs.readFileSync(files.pub, 'utf8'));
    assert.equal(pub.from, 'owner');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

check('pre-planted symlink is refused, target untouched, nothing created', () => {
  const dir = tmpDir();
  try {
    const victim = path.join(dir, 'victim.txt');
    fs.writeFileSync(victim, 'original\n');
    fs.symlinkSync(victim, path.join(dir, 'owner-x25519-private.pem'));
    assert.throws(() => keygen(dir, 'owner'), /refusing to overwrite/);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'original\n');
    assert.deepEqual(fs.readdirSync(dir).sort(),
      ['owner-x25519-private.pem', 'victim.txt']);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

check('second-file failure removes first file, existing files untouched', () => {
  const dir = tmpDir();
  try {
    const keep = path.join(dir, 'keep.txt');
    fs.writeFileSync(keep, 'keep\n');
    const realWrite = fs.writeFileSync;
    let calls = 0;
    fs.writeFileSync = function (...args) {
      calls++;
      if (calls === 2) throw Object.assign(
        new Error('simulated second-file failure'), { code: 'EIO' });
      return realWrite.apply(this, args);
    };
    try {
      assert.throws(() => keygen(dir, 'owner'),
        /simulated second-file failure/);
    } finally { fs.writeFileSync = realWrite; }
    assert.deepEqual(fs.readdirSync(dir), ['keep.txt'],
      'half-written key set removed');
    assert.equal(fs.readFileSync(keep, 'utf8'), 'keep\n');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

console.log(`keygen-test: ${passed} passed`);
