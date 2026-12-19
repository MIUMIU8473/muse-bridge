// Default private-state locations. Private keys must not live in a
// shared/synced folder by default: the default is ~/.muse-bridge/
// (keys/, inbox/), matching cli/mb.js. The legacy
// ~/workspace/muse-bridge-shared/{keys,inbox} is used only when it
// already exists and the new location does not, so existing installs
// keep working; move the directory (or set MB_KEYS_DIR/MB_INBOX) to
// migrate. doctor.js warns while the legacy location is in use.
const fs = require('fs'), os = require('os'), path = require('path');
const warnedPick = new Set(); // pick is called on hot paths: warn once
function pick(envVal, home, name) {
  if (envVal) return envVal;
  const fresh = path.join(home, '.muse-bridge', name);
  const legacy = path.join(home, 'workspace', 'muse-bridge-shared', name);
  // An empty fresh dir (e.g. created by install/doctor) must not
  // shadow a legacy dir that actually holds keys/messages.
  let freshHas = false;
  try { freshHas = fs.readdirSync(fresh).length > 0; warnedPick.delete(fresh); }
  catch (e) { // ENOENT = fresh not created yet, normal; anything else
    // (EACCES) may hide real keys behind a silent legacy fallback.
    if (e && e.code !== 'ENOENT' && !warnedPick.has(fresh)) {
      warnedPick.add(fresh);
      console.error('警告：读取目录失败 (' + fresh + ')：' +
        require('./broker').brokerErrLabel(e) + '，按空目录回退判定');
    }
  }
  if (!freshHas && fs.existsSync(legacy)) return legacy;
  return fresh;
}
function keysDirFromEnv(env = process.env, home = os.homedir()) {
  return pick(env.MB_KEYS_DIR, home, 'keys');
}
function inboxFromEnv(env = process.env, home = os.homedir()) {
  return pick(env.MB_INBOX, home, 'inbox');
}
function isLegacyDir(dir, home = os.homedir()) {
  return dir === path.join(home, 'workspace', 'muse-bridge-shared', 'keys') ||
    dir === path.join(home, 'workspace', 'muse-bridge-shared', 'inbox');
}
module.exports = { keysDirFromEnv, inboxFromEnv, isLegacyDir };
