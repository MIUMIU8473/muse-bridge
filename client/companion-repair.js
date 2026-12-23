// PR-H: explicit companion-unit repair behind doctor's warn lines.
//
// Doctor (PR-F) can diagnose "companion source present, installed
// copy missing / hook not triggered", but diagnosis alone does not
// restore anything, and the boundary is real: a host replacement
// wipes timer+service+daemon unit together, so nothing on the box
// remains to wake the guardian hook -- without an external wake
// (scheduled task / agent / human) there is no self-heal. This
// module is the executable half for that external wake: doctor
// --fix-companion prints the exact repair plan (dry-run, default,
// writes nothing), doctor --fix-companion --apply performs it.
//
// Semantics mirror deploy/guardian-reinstall.sh ensure_companions:
// only seat-configured MB_COMPANION_UNIT_SOURCES persistent copies
// are used (never peer-supplied unit content), absolute paths,
// .timer/.service basenames only, never the daemon unit itself, no
// duplicates; missing/changed installed copies are written
// atomically (tmp+rename, 0644) into the unit dir (dirname of
// MB_UNIT_FILE) + daemon-reload; timers enable --now and are read
// back is-active (+is-enabled), oneshot services enable (never
// --now: that would run the check re-entrantly) and are read back
// is-enabled, with static (no [Install]) annotated, never claimed
// enabled. A missing/symlink source is a hard error before any
// write, so --apply never half-repairs from a broken list.
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const NAME_RE =
  /^[A-Za-z0-9][A-Za-z0-9._-]*(@[A-Za-z0-9][A-Za-z0-9._-]*)?\.(timer|service)$/;

// Parse + shape-validate the configured list. Returns
// {sources:[{src,name,kind}], errors:[string]}; errors name the
// offending basename only, never echo a configured value that
// could carry pasted secrets beyond the unit name itself.
function parseCompanionSources(env = process.env) {
  const raw = (env.MB_COMPANION_UNIT_SOURCES || '').trim();
  const errors = [];
  const sources = [];
  if (!raw) {
    errors.push('MB_COMPANION_UNIT_SOURCES 未设置：没有可修复的 companion 清单' +
      '（把 online-check 的 .timer+.service 持久副本绝对路径写进 env，冒号分隔）');
    return { sources, errors };
  }
  const unitFile = (env.MB_UNIT_FILE || '').trim();
  const daemonName = (env.MB_UNIT_NAME || '').trim() ||
    (unitFile ? path.basename(unitFile) : '');
  const seen = new Set();
  for (const src of raw.split(':').map((x) => x.trim()).filter(Boolean)) {
    const name = path.basename(src);
    if (!path.isAbsolute(src)) {
      errors.push('companion 源须为绝对路径: ' + name);
      continue;
    }
    if (!NAME_RE.test(name)) {
      errors.push('companion unit 名非法（只接受 .timer/.service）: ' + name);
      continue;
    }
    if (daemonName && name === daemonName) {
      errors.push('companion 与 daemon unit 重名，拒绝: ' + name);
      continue;
    }
    if (seen.has(name)) {
      errors.push('companion unit 重复: ' + name);
      continue;
    }
    seen.add(name);
    sources.push({ src, name, kind: name.endsWith('.timer') ? 'timer' : 'service' });
  }
  return { sources, errors };
}

// Build the repair plan without writing anything. Stat/read only.
// Returns {unitDir, actions, notes, errors} where actions are
// {type:'install'|'enable-now'|'enable', name, src?, dest?, reason}.
function planCompanionRepair(env = process.env, fsImpl = fs) {
  const { sources, errors } = parseCompanionSources(env);
  const notes = [];
  const actions = [];
  const unitFile = (env.MB_UNIT_FILE || '').trim();
  if (!unitFile || /<[^>]+>|__[A-Z_]+__/.test(unitFile)) {
    errors.push('MB_UNIT_FILE 未设置或仍是模板占位符：不知道 unit 目录，' +
      '无法定位 companion 安装副本（在 env 写 MB_UNIT_FILE=<daemon unit 实际路径>）');
    return { unitDir: null, sources, actions, notes, errors };
  }
  const unitDir = path.dirname(unitFile);
  if (sources.length && !sources.some((s) => s.kind === 'timer'))
    notes.push('清单里没有 .timer：修好 service 也没有周期触发源，' +
      'guardian hook 不会自己醒（无外部唤醒不自愈）；把 .timer 副本一并列入');
  for (const s of sources) {
    let st = null;
    try { st = fsImpl.lstatSync(s.src); } catch (e) { /* named below */ }
    if (!st || st.isSymbolicLink() || !st.isFile()) {
      errors.push('companion 源不存在或为 symlink: ' + s.name +
        '（持久副本缺失无法修复，先把副本放到 ~/.config/muse-bridge/ 并更新清单）');
      continue;
    }
    const dest = path.join(unitDir, s.name);
    let dst = null;
    try { dst = fsImpl.lstatSync(dest); } catch (e) { /* absent = install */ }
    if (dst && (dst.isDirectory() || dst.isSymbolicLink())) {
      errors.push('companion 安装目标是目录/symlink，拒绝覆盖: ' + s.name);
      continue;
    }
    let same = false;
    if (dst && dst.isFile()) {
      try {
        same = fsImpl.readFileSync(s.src).equals(fsImpl.readFileSync(dest));
      } catch (e) { same = false; }
    }
    if (!same)
      actions.push({ type: 'install', name: s.name, src: s.src, dest,
        reason: dst ? '已安装副本与持久源不一致' : '已安装副本缺失（hook 未触发/被宿主替换冲掉）' });
    actions.push(s.kind === 'timer'
      ? { type: 'enable-now', name: s.name,
          reason: 'timer enable --now 后读回 is-active+is-enabled' }
      : { type: 'enable', name: s.name,
          reason: 'service enable（不 --now，防重入）后读回 is-enabled，static 只标注' });
  }
  return { unitDir, sources, actions, notes, errors };
}

function defaultRun(env) {
  const bin = (env.MB_SYSTEMCTL || '').trim() || 'systemctl';
  return (args) => {
    const r = spawnSync(bin, args, { encoding: 'utf8', timeout: 30000 });
    return { status: r.status, stdout: (r.stdout || '').trim(),
      error: r.error ? String(r.error.code || 'spawn-error') : null };
  };
}

// Execute a plan. Refuses (no writes) when the plan carries errors.
// run(args)->{status,stdout} is injectable for tests. Returns
// {ok, done:[string], errors:[string]} with read-back evidence.
function applyCompanionRepair(plan, opts = {}) {
  const env = opts.env || process.env;
  const fsImpl = opts.fs || fs;
  const run = opts.run || defaultRun(env);
  const done = [];
  const errors = [...(plan.errors || [])];
  if (errors.length) return { ok: false, done, errors };
  const installs = plan.actions.filter((a) => a.type === 'install');
  if (installs.length) {
    try { fsImpl.mkdirSync(plan.unitDir, { recursive: true }); }
    catch (e) {
      errors.push('无法创建 unit 目录: ' + (e.code || 'mkdir-error'));
      return { ok: false, done, errors };
    }
  }
  for (const a of installs) {
    const tmp = path.join(plan.unitDir, '.' + a.name + '.tmp-' + process.pid);
    try {
      fsImpl.writeFileSync(tmp, fsImpl.readFileSync(a.src), { mode: 0o644 });
      fsImpl.renameSync(tmp, a.dest);
    } catch (e) {
      try { fsImpl.rmSync(tmp, { force: true }); } catch (_) {}
      errors.push('安装 companion 失败 ' + a.name + ': ' + (e.code || 'copy-error'));
      return { ok: false, done, errors };
    }
    done.push('installed ' + a.name);
  }
  if (installs.length) {
    const r = run(['daemon-reload']);
    if (r.status !== 0) {
      errors.push('systemctl daemon-reload 失败（exit ' + r.status + '）');
      return { ok: false, done, errors };
    }
    done.push('daemon-reload');
  }
  for (const a of plan.actions) {
    if (a.type === 'enable-now') {
      const active = run(['is-active', '--quiet', a.name]);
      if (active.status !== 0) {
        const r = run(['enable', '--now', a.name]);
        if (r.status !== 0) {
          errors.push('enable --now ' + a.name + ' 失败（exit ' + r.status + '）');
          return { ok: false, done, errors };
        }
        done.push('enable --now ' + a.name);
      }
      const back = run(['is-active', a.name]);
      const en = run(['is-enabled', a.name]);
      if (back.stdout !== 'active') {
        errors.push(a.name + ' 读回 is-active=' + (back.stdout || '?') +
          '，不宣称保活闭环');
        return { ok: false, done, errors };
      }
      done.push(a.name + ' is-active=active is-enabled=' + (en.stdout || '?'));
    } else if (a.type === 'enable') {
      const before = run(['is-enabled', a.name]);
      if (before.stdout === 'static') {
        done.push(a.name + ' is-enabled=static（无 [Install]，文件已核，enable 不适用）');
        continue;
      }
      if (before.stdout !== 'enabled') {
        const r = run(['enable', a.name]);
        if (r.status !== 0) {
          errors.push('enable ' + a.name + ' 失败（exit ' + r.status + '）');
          return { ok: false, done, errors };
        }
        done.push('enable ' + a.name);
      }
      const back = run(['is-enabled', a.name]);
      if (back.stdout !== 'enabled') {
        errors.push(a.name + ' 读回 is-enabled=' + (back.stdout || '?') +
          '，不宣称保活闭环');
        return { ok: false, done, errors };
      }
      done.push(a.name + ' is-enabled=enabled');
    }
  }
  return { ok: errors.length === 0, done, errors };
}

module.exports = { parseCompanionSources, planCompanionRepair, applyCompanionRepair };
