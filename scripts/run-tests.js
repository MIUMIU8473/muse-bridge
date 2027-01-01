#!/usr/bin/env node
// Test suite runner (external review item 5: Windows support).
// POSIX: runs every suite in order, same as the old shell chain.
// win32: bash suites are skipped BY NAME and listed in the summary;
// in-suite check skips (lines starting "skip ") are counted and
// listed separately too, so a skipped check never inflates the
// passed count unnoticed. Nothing is silently skipped. Exit code
// is nonzero if any run suite fails.
const { spawnSync } = require('child_process');
const path = require('path');
const SUITES = [
  { kind: 'node', file: 'client/test.js' },
  { kind: 'node', file: 'client/queue-test.js' },
  { kind: 'node', file: 'client/outbox-test.js' },
  { kind: 'node', file: 'client/owner-test.js' },
  { kind: 'node', file: 'client/group-test.js' },
  { kind: 'node', file: 'client/groupwire-test.js' },
  { kind: 'node', file: 'client/owner-resync-test.js' },
  { kind: 'node', file: 'client/member-resync-test.js' },
  { kind: 'node', file: 'client/owner-room-test.js' },
  { kind: 'node', file: 'client/read-test.js' },
  { kind: 'node', file: 'client/keepalive-test.js' },
  { kind: 'node', file: 'client/daemon-test.js' },
  { kind: 'node', file: 'client/multi-peer-test.js' },
  { kind: 'node', file: 'owner/keygen-test.js' },
  { kind: 'node', file: 'owner/owner-group-test.js' },
  { kind: 'node', file: 'owner/web-group-test.js' },
  { kind: 'node', file: 'owner/shell-test.js' },
  { kind: 'node', file: 'owner/web-priv-purge-test.js' },
  { kind: 'node', file: 'owner/web-config-test.js' },
  { kind: 'node', file: 'owner/web-serve-test.js' },
  { kind: 'node', file: 'owner/config-test.js' },
  { kind: 'node', file: 'owner/web-net-test.js' },
  { kind: 'node', file: 'owner/web-errors-test.js' },
  { kind: 'node', file: 'owner/web-room-action-ux-test.js' },
  { kind: 'node', file: 'client/presence-test.js' },
  { kind: 'node', file: 'client/audit-test.js' },
  { kind: 'node', file: 'client/join-test.js' },
  { kind: 'node', file: 'client/register-test.js' },
  { kind: 'node', file: 'client/doctor-test.js' },
  { kind: 'node', file: 'client/companion-repair-test.js' },
  { kind: 'node', file: 'client/visibility-test.js' },
  { kind: 'bash', file: 'deploy/guardian-check-test.sh' },
  { kind: 'bash', file: 'deploy/guardian-reinstall-test.sh' },
  { kind: 'bash', file: 'deploy/proxy-env-refresh-test.sh' },
  { kind: 'bash', file: 'deploy/guardian-auto-recover-test.sh' },
  { kind: 'bash', file: 'deploy/install-args-test.sh' },
  { kind: 'bash', file: 'deploy/install-systemd-test.sh' },
  { kind: 'node', file: 'client/env-int-test.js' },
  { kind: 'node', file: 'client/topic-test.js' },
  { kind: 'node', file: 'client/broker-test.js' },
  { kind: 'node', file: 'cli/mb-test.js' },
  { kind: 'node', file: 'client/atomic-test.js' },
  { kind: 'node', file: 'client/extra-args-test.js' },
  { kind: 'node', file: 'client/reack-test.js' },
  { kind: 'node', file: 'client/inbound-limit-test.js' },
  { kind: 'node', file: 'client/proxy-refresh-test.js' },
  { kind: 'node', file: 'client/ack-semantics-test.js' },
  { kind: 'node', file: 'client/reconcile-test.js' },
  { kind: 'node', file: 'client/offline-triage-test.js' },
  { kind: 'node', file: 'client/proxy-probe-test.js' },
  { kind: 'node', file: 'client/rooms-test.js' },
  { kind: 'node', file: 'client/code-version-test.js' },
  { kind: 'node', file: 'client/snapshot-test.js' },
];
const root = path.join(__dirname, '..');
const skipped = [];
const checkSkips = [];
let failed = 0;
for (const s of SUITES) {
  if (s.kind === 'bash' && process.platform === 'win32') {
    skipped.push(s.file + ' (bash suite, win32)');
    console.log('skip - ' + s.file + ' (bash suite, win32)');
    continue;
  }
  const r = spawnSync(s.kind === 'bash' ? 'bash' : process.execPath,
    [path.join(root, s.file)],
    { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (r.stdout) process.stdout.write(r.stdout);
  if (r.stderr) process.stderr.write(r.stderr);
  for (const line of (r.stdout || '').split('\n')) {
    if (/^skip[ (]/.test(line)) checkSkips.push(s.file + ': ' + line.trim());
  }
  if (r.status !== 0) { failed++; console.log('FAIL - ' + s.file); break; }
}
console.log(`suites: ${SUITES.length} total, ${skipped.length} skipped` +
  (skipped.length ? ' [' + skipped.join('; ') + ']' : '') +
  `, ${checkSkips.length} checks skipped` +
  (checkSkips.length ? ' [' + checkSkips.join('; ') + ']' : '') +
  `, ${failed} failed`);
process.exit(failed ? 1 : 0);
