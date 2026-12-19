// Extra CLI arguments must fail by count only, never echo the token
// (a pasted --bogus=<value> must not land in errors/logs) and never
// be silently ignored: bench/listen/send-read take one positional,
// send/doctor take none (send --group silently going pairwise is
// the real risk), guardian-check.sh takes none (exit 2 usage).
// All checks run before any broker/key/env use, bare env suffices.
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
    ['bench extra arg fails by count, value not echoed', 'client/bench.js',
      ['5', '--bogus=pasted-secret'], 1, /bench\.js 多余参数 1 个/],
    ['listen extra arg fails by count, value not echoed', 'client/listen.js',
      ['5', '--bogus=pasted-secret'], 1, /listen\.js 多余参数 1 个/],
    ['send-read extra arg fails by count, value not echoed',
      'client/send-read.js',
      ['123e4567-e89b-12d3-a456-426614174000', '--bogus=pasted-secret'], 1,
      /send-read\.js 多余参数 1 个/],
    ['send --group fails instead of silent pairwise', 'client/send.js',
      ['--bogus=pasted-secret'], 1, /send\.js 不接受参数（1 个）/],
    ['doctor arg fails by count, value not echoed', 'client/doctor.js',
      ['--bogus=pasted-secret'], 1, /doctor\.js 不接受参数（1 个）/],
    ['guardian-check arg fails exit 2 by count, value not echoed',
      'deploy/guardian-check.sh', ['--bogus=pasted-secret'], 2,
      /guardian-check\.sh 不接受参数（1 个）/],
    ['install-systemd unknown flag names flag only, value not echoed',
      'deploy/install-systemd.sh', ['--bogus=pasted-secret'], 1,
      /未知参数 --bogus/],
    ['guardian-reinstall unknown flag names flag only, value not echoed',
      'deploy/guardian-reinstall.sh', ['--bogus=pasted-secret'], 2,
      /未知参数 --bogus/],
    ['install unknown flag names flag only, value not echoed',
      'install.sh', ['--bogus=pasted-secret'], 1, /未知参数 --bogus/],
    ['mb unexpected argument not echoed', 'cli/mb.js',
      ['join', 'pasted-secret'], 1, /unexpected argument/],
    ['client owner unexpected argument not echoed', 'client/owner.js',
      ['join', 'pasted-secret'], 1, /unexpected argument/],
  ];
  for (const [name, file, args, code, re] of cases) {
    const r = await run(file, args);
    assert.strictEqual(r.code, code, name + ': ' + r.stdout + r.stderr);
    assert.ok(re.test(r.stderr), name + ': ' + r.stderr);
    assert.ok(!r.stderr.includes('pasted-secret'), name + ': ' + r.stderr);
    passed++; console.log('ok - ' + name);
  }
  console.log('extra-args-test: ' + passed + ' passed');
})().catch((e) => { console.error(e); process.exit(1); });
