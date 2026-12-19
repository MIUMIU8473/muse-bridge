// Extra CLI arguments must fail naming the token, never be silently
// ignored: bench/listen/send-read take one positional, send/doctor
// take none (send --group silently going pairwise is the real risk),
// guardian-check.sh takes none (exit 2 usage). All checks run before
// any broker/key/env use, so a bare environment suffices.
const path = require('path');
const { execFile } = require('child_process');
const assert = require('assert');

const run = (file, args) => new Promise((resolve) => {
  const cmd = file.endsWith('.sh') ? 'bash' : process.execPath;
  const p = execFile(cmd, [path.join(__dirname, '..', file), ...args],
    { env: { PATH: process.env.PATH } },
    (err, stdout, stderr) =>
      resolve({ code: err ? err.code : 0, stdout, stderr }));
  p.stdin.end();
});

(async () => {
  let passed = 0;
  const cases = [
    ['bench extra arg fails naming it', 'client/bench.js',
      ['5', 'bogus-extra'], 1, /bench\.js 多余参数：bogus-extra/],
    ['listen extra arg fails naming it', 'client/listen.js',
      ['5', 'bogus-extra'], 1, /listen\.js 多余参数：bogus-extra/],
    ['send-read extra arg fails naming it', 'client/send-read.js',
      ['123e4567-e89b-12d3-a456-426614174000', 'bogus-extra'], 1,
      /send-read\.js 多余参数：bogus-extra/],
    ['send --group fails instead of silent pairwise', 'client/send.js',
      ['--group'], 1, /send\.js 不接受参数：--group/],
    ['doctor arg fails naming it', 'client/doctor.js',
      ['bogus-extra'], 1, /doctor\.js 不接受参数：bogus-extra/],
    ['guardian-check arg fails exit 2 naming it',
      'deploy/guardian-check.sh', ['bogus-extra'], 2,
      /guardian-check\.sh 不接受参数：bogus-extra/],
  ];
  for (const [name, file, args, code, re] of cases) {
    const r = await run(file, args);
    assert.strictEqual(r.code, code, name + ': ' + r.stdout + r.stderr);
    assert.ok(re.test(r.stderr), name + ': ' + r.stderr);
    passed++; console.log('ok - ' + name);
  }
  console.log('extra-args-test: ' + passed + ' passed');
})().catch((e) => { console.error(e); process.exit(1); });
