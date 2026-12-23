// PR-H companion-repair tests: dry-run writes nothing, --apply
// installs + enables with read-back, missing source is a hard
// error before any write. Fake systemctl via injected run().
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { planCompanionRepair, applyCompanionRepair } =
  require('./companion-repair');

let n = 0;
const check = (name, fn) => { fn(); n++; console.log('ok - ' + name); };

function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-companion-'));
  const persist = path.join(dir, 'persist'); fs.mkdirSync(persist);
  const unitDir = path.join(dir, 'units'); fs.mkdirSync(unitDir);
  const timer = path.join(persist, 'muc-online-check.timer');
  const svc = path.join(persist, 'muc-online-check.service');
  fs.writeFileSync(timer, '[Timer]\nOnUnitActiveSec=30s\n[Install]\nWantedBy=timers.target\n');
  fs.writeFileSync(svc, '[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n');
  const env = {
    MB_COMPANION_UNIT_SOURCES: timer + ':' + svc,
    MB_UNIT_FILE: path.join(unitDir, 'muc-daemon.service'),
  };
  return { dir, persist, unitDir, timer, svc, env };
}

// Fake systemctl: records calls, state flips on enable.
function fakeSystemctl() {
  const calls = [];
  const state = { active: false, enabled: {} };
  const run = (args) => {
    calls.push(args.join(' '));
    const [cmd, ...rest] = args;
    const name = rest[rest.length - 1];
    if (cmd === 'daemon-reload') return { status: 0, stdout: '' };
    if (cmd === 'is-active')
      return rest.includes('--quiet')
        ? { status: state.active ? 0 : 3, stdout: '' }
        : { status: state.active ? 0 : 3, stdout: state.active ? 'active' : 'inactive' };
    if (cmd === 'is-enabled')
      return { status: state.enabled[name] ? 0 : 1,
        stdout: state.enabled[name] ? 'enabled' : 'disabled' };
    if (cmd === 'enable') {
      state.enabled[name] = true;
      if (rest.includes('--now')) state.active = true;
      return { status: 0, stdout: '' };
    }
    return { status: 1, stdout: '' };
  };
  return { calls, run, state };
}

check('plan: missing installed copies -> install+enable actions, writes nothing', () => {
  const f = fixture();
  const plan = planCompanionRepair(f.env);
  assert.deepStrictEqual(plan.errors, []);
  assert.deepStrictEqual(plan.actions.map((a) => a.type + ' ' + a.name), [
    'install muc-online-check.timer', 'enable-now muc-online-check.timer',
    'install muc-online-check.service', 'enable muc-online-check.service',
  ]);
  assert.deepStrictEqual(fs.readdirSync(f.unitDir), []); // dry-run/plan 落盘为零
});

check('apply: installs copies, daemon-reload, enable+read-back evidence', () => {
  const f = fixture();
  const fake = fakeSystemctl();
  const r = applyCompanionRepair(planCompanionRepair(f.env),
    { env: f.env, run: fake.run });
  assert.strictEqual(r.ok, true, JSON.stringify(r));
  assert.strictEqual(
    fs.readFileSync(path.join(f.unitDir, 'muc-online-check.timer'), 'utf8'),
    fs.readFileSync(f.timer, 'utf8'));
  assert.ok(fake.calls.includes('daemon-reload'), fake.calls.join(';'));
  assert.ok(fake.calls.includes('enable --now muc-online-check.timer'));
  assert.ok(fake.calls.includes('enable muc-online-check.service'));
  assert.ok(!fake.calls.some((c) => c === 'enable --now muc-online-check.service'),
    'service must never enable --now (re-entrant check)');
  assert.ok(r.done.some((d) => d.includes('is-active=active')), r.done.join(';'));
  assert.ok(r.done.some((d) => d.includes('muc-online-check.service is-enabled=enabled')));
  // idempotent second run: no install, no re-enable
  const fake2 = fakeSystemctl();
  fake2.state.active = true;
  fake2.state.enabled = { 'muc-online-check.timer': true, 'muc-online-check.service': true };
  const plan2 = planCompanionRepair(f.env);
  assert.ok(!plan2.actions.some((a) => a.type === 'install'));
  const r2 = applyCompanionRepair(plan2, { env: f.env, run: fake2.run });
  assert.strictEqual(r2.ok, true, JSON.stringify(r2));
  assert.ok(!fake2.calls.some((c) => c.startsWith('enable ')), fake2.calls.join(';'));
});

check('missing source: hard error, apply refuses before any write', () => {
  const f = fixture();
  const env = { ...f.env,
    MB_COMPANION_UNIT_SOURCES: path.join(f.persist, 'gone.timer') + ':' + f.svc };
  const plan = planCompanionRepair(env);
  assert.ok(plan.errors.some((e) => e.includes('gone.timer')), plan.errors.join(';'));
  const fake = fakeSystemctl();
  const r = applyCompanionRepair(plan, { env, run: fake.run });
  assert.strictEqual(r.ok, false);
  assert.deepStrictEqual(fs.readdirSync(f.unitDir), []);
  assert.deepStrictEqual(fake.calls, []);
});

check('shape guards: relative path / daemon-name / duplicate / no timer note', () => {
  const f = fixture();
  let plan = planCompanionRepair({ ...f.env,
    MB_COMPANION_UNIT_SOURCES: 'relative/x.timer' });
  assert.ok(plan.errors.some((e) => e.includes('绝对路径')), plan.errors.join(';'));
  plan = planCompanionRepair({ ...f.env,
    MB_COMPANION_UNIT_SOURCES: path.join(f.persist, 'muc-daemon.service') });
  assert.ok(plan.errors.some((e) => e.includes('重名')), plan.errors.join(';'));
  plan = planCompanionRepair({ ...f.env,
    MB_COMPANION_UNIT_SOURCES: f.timer + ':' + f.timer });
  assert.ok(plan.errors.some((e) => e.includes('重复')), plan.errors.join(';'));
  plan = planCompanionRepair({ ...f.env, MB_COMPANION_UNIT_SOURCES: f.svc });
  assert.deepStrictEqual(plan.errors, []);
  assert.ok(plan.notes.some((x) => x.includes('没有 .timer')), plan.notes.join(';'));
  plan = planCompanionRepair({ ...f.env, MB_UNIT_FILE: '' });
  assert.ok(plan.errors.some((e) => e.includes('MB_UNIT_FILE')), plan.errors.join(';'));
});

check('doctor CLI: --fix-companion dry-run default, --apply repairs, bad flag rejected', () => {
  const f = fixture();
  const doctor = path.join(__dirname, 'doctor.js');
  const env = { ...process.env, ...f.env };
  let r = spawnSync(process.execPath, [doctor, '--fix-companion'],
    { env, encoding: 'utf8' });
  assert.strictEqual(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /dry-run/);
  assert.match(r.stdout, /无外部唤醒.*不自愈/);
  assert.match(r.stdout, /将执行 install muc-online-check\.timer/);
  assert.deepStrictEqual(fs.readdirSync(f.unitDir), []); // dry-run 不落盘
  // --apply with a fake systemctl on PATH via MB_SYSTEMCTL script
  const fakeBin = path.join(f.dir, 'fake-systemctl');
  const stateFile = path.join(f.dir, 'state.json');
  fs.writeFileSync(stateFile, JSON.stringify({ active: false, enabled: {} }));
  fs.writeFileSync(fakeBin, `#!/usr/bin/env node
const fs=require('fs');const f=${JSON.stringify(stateFile)};
const s=JSON.parse(fs.readFileSync(f,'utf8'));const a=process.argv.slice(2);
const name=a[a.length-1];
if(a[0]==='daemon-reload')process.exit(0);
if(a[0]==='is-active'){const q=a.includes('--quiet');
  if(!q)console.log(s.active?'active':'inactive');process.exit(s.active?0:3)}
if(a[0]==='is-enabled'){console.log(s.enabled[name]?'enabled':'disabled');
  process.exit(s.enabled[name]?0:1)}
if(a[0]==='enable'){s.enabled[name]=true;if(a.includes('--now'))s.active=true;
  fs.writeFileSync(f,JSON.stringify(s));process.exit(0)}
process.exit(1);
`, { mode: 0o755 });
  r = spawnSync(process.execPath, [doctor, '--fix-companion', '--apply'],
    { env: { ...env, MB_SYSTEMCTL: fakeBin }, encoding: 'utf8' });
  assert.strictEqual(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /is-active=active/);
  assert.ok(fs.existsSync(path.join(f.unitDir, 'muc-online-check.timer')));
  // unknown flag still rejected, value not echoed
  r = spawnSync(process.execPath, [doctor, '--bogus=pasted-secret'],
    { env, encoding: 'utf8' });
  assert.strictEqual(r.status, 1);
  assert.ok(!(r.stdout + r.stderr).includes('pasted-secret'));
  // --apply alone (no --fix-companion) rejected: apply must be explicit pair
  r = spawnSync(process.execPath, [doctor, '--apply'],
    { env, encoding: 'utf8' });
  assert.strictEqual(r.status, 1);
});

console.log(`companion-repair-test: ${n} passed`);
