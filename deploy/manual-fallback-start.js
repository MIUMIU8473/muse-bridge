#!/usr/bin/env node
// Manual-supervisor fallback starter (batch 1 takeover rollback,
// 2026-12-22). When a unit takeover fails after the manual
// supervisor was stopped, guardian-reinstall.sh runs this to put
// the manual guardian back — never leave the daemon naked.
//
// The home env file is parsed as data (systemd EnvironmentFile
// KEY=VALUE lines, never sourced/executed) and injected into the
// child process env only: secret values never appear in argv,
// stdout or logs. MB_GUARDIAN_SOURCE is forced to "manual" (the
// truth after a rollback; the env file may still claim
// systemd-system from before the host replacement, which would
// also block the next takeover discrimination from being honest
// in presence). Overrides: MB_ENV_FILE, MB_STATE_DIR,
// MB_DAEMON_JS (tests).
'use strict';
const fs = require('fs'), os = require('os'), path = require('path');
const { spawn } = require('child_process');

function main(env = process.env) {
  const envFile = env.MB_ENV_FILE ||
    path.join(os.homedir(), '.config', 'muse-bridge',
      'muse-bridge.env');
  const stateDir = env.MB_STATE_DIR ||
    path.join(env.XDG_STATE_HOME ||
      path.join(os.homedir(), '.local', 'state'), 'muse-bridge');
  const daemonJs = env.MB_DAEMON_JS ||
    path.join(__dirname, '..', 'client', 'daemon.js');
  let text;
  try { text = fs.readFileSync(envFile, 'utf8'); }
  catch (e) {
    console.error('manual fallback: env file unreadable (' +
      envFile + '), not starting');
    return 1;
  }
  const childEnv = { ...env };
  let keys = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (!m) continue; // malformed line: skip, never echo it
    let v = m[2].trim();
    if (v.length >= 2 &&
        ((v.startsWith('"') && v.endsWith('"')) ||
         (v.startsWith("'") && v.endsWith("'"))))
      v = v.slice(1, -1);
    childEnv[m[1]] = v; keys++;
  }
  childEnv.MB_GUARDIAN_SOURCE = 'manual';
  delete childEnv.MB_SUPERVISED; // supervisor sets it for its child
  let stdio = 'ignore';
  try {
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    const fd = fs.openSync(path.join(stateDir, 'daemon.log'),
      'a', 0o600);
    stdio = ['ignore', fd, fd];
  } catch (e) { /* log is best-effort; starting matters more */ }
  let child;
  try {
    child = spawn(process.execPath, [daemonJs, 'supervise'],
      { detached: true, stdio, env: childEnv });
  } catch (e) {
    console.error('manual fallback: spawn failed');
    return 1;
  }
  child.on('error', () => {});
  child.unref();
  console.log('fallback_started=1 env_keys=' + keys +
    ' guardian_source=manual');
  return 0;
}
if (require.main === module) process.exit(main());
module.exports = { main };
