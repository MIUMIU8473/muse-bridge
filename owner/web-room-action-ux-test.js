// Owner web room-action UX (Bibby 2026-12-30): remove silently
// failed twice with no error. Every failure path must alert, add
// accepts a pasted join package, remove is a dropdown.
const fs = require('fs'), path = require('path');
const crypto = require('crypto'), assert = require('assert'), vm = require('vm');
const html = fs.readFileSync(path.join(__dirname, 'web', 'index.html'), 'utf8');
const protocolJs = fs.readFileSync(path.join(__dirname, 'web', 'protocol.js'), 'utf8');
const m = protocolJs.match(/\/\* MB-CRYPTO-BEGIN \*\/([\s\S]*?)\/\* MB-CRYPTO-END \*\//);
assert.ok(m, 'MB-CRYPTO block not found');
const sandbox = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, atob, console, URL };
vm.createContext(sandbox);
vm.runInContext(m[1] + '\n;globalThis.__MB = MB;', sandbox);
const MB = sandbox.__MB;
let passed = 0;
const check = async (n, fn) => { await fn(); passed++; console.log('ok - ' + n); };

function pub(name) {
  const x = crypto.generateKeyPairSync('x25519');
  const ed = crypto.generateKeyPairSync('ed25519');
  return { from: name,
    x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }) };
}

(async () => {
  await check('parseJoinPackage accepts public-keys JSON', async () => {
    const p = pub('ada');
    const pkg = MB.parseJoinPackage(JSON.stringify(p));
    assert.strictEqual(pkg.name, 'ada');
    assert.strictEqual(pkg.keys.x25519, p.x25519);
    assert.strictEqual(pkg.fingerprint, null);
    const fp = await MB.fingerprintOf(pkg.keys);
    const withFp = MB.parseJoinPackage(JSON.stringify({ ...p, fingerprint: fp }));
    assert.strictEqual(withFp.fingerprint, fp);
  });
  await check('parseJoinPackage rejects every defect loudly', async () => {
    const p = pub('ada');
    for (const [text, re] of [
      ['not json', /不是合法 JSON/],
      ['[]', /JSON 对象/],
      [JSON.stringify({ x25519: p.x25519, ed25519: p.ed25519 }), /成员 id/],
      [JSON.stringify({ from: 'bad name!', x25519: p.x25519, ed25519: p.ed25519 }), /成员 id/],
      [JSON.stringify({ from: 'ada', ed25519: p.ed25519 }), /x25519 公钥/],
      [JSON.stringify({ from: 'ada', x25519: p.x25519 }), /ed25519 公钥/],
      [JSON.stringify({ ...p, fingerprint: 'xyz' }), /64 位十六进制/],
    ]) assert.throws(() => MB.parseJoinPackage(text), re, text);
    const priv = crypto.generateKeyPairSync('x25519').privateKey
      .export({ type: 'pkcs8', format: 'pem' });
    assert.throws(() => MB.parseJoinPackage(
      JSON.stringify({ from: 'ada', x25519: priv, ed25519: p.ed25519 })),
      /私钥，拒绝导入/);
  });
  await check('roomAction: no silent return, all outcomes alert', async () => {
    const start = html.indexOf('async function roomAction(room, kind)');
    const end = html.indexOf("$('sendTarget').addEventListener", start);
    assert.ok(start > 0 && end > start);
    const body = html.slice(start, end);
    // The old silent swallows are gone.
    assert.ok(!/if \(!isCurrent\(\)\) \{ dist\.keyBytes\.fill\(0\); return; \}/.test(body));
    assert.ok(!/if \(!isCurrent\(\)\) return;/.test(body));
    assert.ok(!/if \(!installed \|\| !isCurrent\(\)\) return;/.test(body));
    // No hand-typed member id prompts remain in room actions.
    assert.ok(!body.includes('window.prompt'), 'prompt still used');
    // Dropdown remove + paste-package add are wired.
    assert.ok(body.includes("label: '选择要移除的成员'"));
    assert.ok(body.includes('粘贴申请人申请包'));
    assert.ok(body.includes('importJoinPackage'));
    // Cancel, failure and success all alert; success carries epoch.
    assert.ok(body.includes("roomActionAlert('已取消移除成员"));
    assert.ok(body.includes('成功：房间'));
    assert.ok(body.includes('新 epoch'));
    assert.ok(/catch \(e\) \{[\s\S]*?fail\(/.test(body));
    // Epoch-conflict and disconnect paths throw specific errors.
    assert.ok(body.includes('epoch 冲突'));
    assert.ok(body.includes('连接已断开'));
  });
  await check('importJoinPackage verifies fingerprint', async () => {
    assert.ok(html.includes('申请包指纹与公钥算出的指纹不一致'));
    assert.ok(html.includes('已导入过不同的公钥，拒绝覆盖'));
  });
  console.log(passed + ' passed');
})().catch((e) => { console.error(e); process.exit(1); });
