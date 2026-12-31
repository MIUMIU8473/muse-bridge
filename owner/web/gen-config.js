#!/usr/bin/env node
// Migrate/validate the ONE owner config file.
//
// Historically this generated owner/web/config.local.json + .js copies
// of owner.config.json, and the copies went stale (edit one file, the
// page reads the other). That is gone: the owner CLI, serve.js and the
// web page all read ~/.muse-bridge/owner.config.json (MB_CONFIG to
// override) through ../config.js, with member public keys injected
// live from keysDir. This tool now only:
//   1. migrates a legacy owner.config.json (repo root / owner/ / cwd)
//      into the canonical file if that does not exist yet,
//   2. deletes the stale generated config.local.json/.js copies,
//   3. validates the result and prints a secret-free summary.
// Private keys are never read or written. Never prints secrets.
'use strict';

const fs = require('fs');
const path = require('path');
const { canonicalConfigPath, resolveOwnerConfig, readOwnerConfigFile,
  buildWebConfig, assertNoPrivatePemInPublicFields } = require('../config');

const webDir = __dirname;
const resolved = resolveOwnerConfig({});

if (resolved.source === 'none') {
  console.error('未找到 owner 配置。请把配置写到这一个文件：' +
    canonicalConfigPath());
  console.error('字段示例见 owner/owner.config.example.json' +
    '（broker/topic/ownerName/keysDir/rooms/roomMembers）。');
  process.exit(1);
}

let configPath = resolved.path;
if (resolved.source === 'legacy') {
  // Validate BEFORE the copy lands: a legacy file with private
  // material in a public-key field is refused, never migrated.
  try {
    assertNoPrivatePemInPublicFields(readOwnerConfigFile(resolved.path) || {});
  } catch (e) {
    console.error('错误：' + e.message);
    process.exit(1);
  }
  const canonical = canonicalConfigPath();
  fs.mkdirSync(path.dirname(canonical), { recursive: true });
  fs.copyFileSync(resolved.path, canonical);
  try { fs.chmodSync(canonical, 0o600); } catch { /* Windows */ }
  console.log('已迁移旧配置到唯一文件：' + canonical);
  console.log('旧文件保留未删，确认无误后可手动删除：' + resolved.path);
  configPath = canonical;
}
if (resolved.ignored.length)
  console.log('注意：以下同名配置文件不会被读取，可删除：' +
    resolved.ignored.join(', '));

// Remove stale generated copies so nothing can read them again.
for (const name of ['config.local.json', 'config.local.js']) {
  const stale = path.join(webDir, name);
  if (fs.existsSync(stale)) {
    fs.unlinkSync(stale);
    console.log('已删除过期生成副本：' + stale);
  }
}

const fileCfg = readOwnerConfigFile(configPath) || {};
let out;
try {
  out = buildWebConfig(fileCfg, {});
} catch (e) {
  console.error('错误：' + e.message);
  process.exit(1);
}
console.log('唯一配置文件：' + configPath);
console.log('Summary: broker=' + (out.broker ? 'set' : 'MISSING') +
  ', topic=' + (out.topic ? 'set' : 'MISSING') +
  ', rooms=' + ((out.rooms || [out.room]).filter(Boolean).join(',') || 'MISSING') +
  ', private-key=not-written' +
  ', memberKeys=' + out.memberKeys.length +
  ' (' + out.memberKeys.map((m) => m.from).join(', ') + ')');
if (!out.broker || !out.topic) {
  console.error('配置不完整：broker/topic 必填，改完刷新网页即可，不用再生成。');
  process.exit(1);
}
console.log('网页与程序都读这一个文件；以后改配置只改它，刷新生效。');
