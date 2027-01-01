#!/usr/bin/env node
// Local static server for the owner web viewer.
//
// Why not `npx serve owner/web` / `python3 -m http.server -d owner/web`?
// Those bind 0.0.0.0 by default, so anyone on the LAN could fetch the
// owner config — and that config carries the private topic. The one
// config file is ~/.muse-bridge/owner.config.json (see ../config.js);
// this server reads it live per request and serves it, with public
// keys injected, at /config.local.json. No generated copy exists.
// This server therefore:
//   - binds loopback only (127.0.0.1; a non-loopback --host is refused),
//   - serves an allowlist of files only (no directory listing, no
//     traversal, gen-config.js and anything else is 404),
//   - sends no-store on the local config so edits take effect and the
//     topic is not cached by intermediaries (there are none on loopback,
//     but the header keeps the intent explicit).
// Usage: node owner/web/serve.js [--port 8080]
'use strict';
const fs = require('fs');
const http = require('http');
const path = require('path');

const WEB_DIR = __dirname;
const { resolveOwnerConfig, readOwnerConfigFile, buildWebConfig } =
  require('../config');
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
// pathname -> { file, type, noStore }
const ALLOWLIST = new Map([
  ['/', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/index.html', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/style.css', { file: 'style.css', type: 'text/css; charset=utf-8' }],
  ['/view.js', { file: 'view.js', type: 'text/javascript; charset=utf-8' }],
  ['/protocol.js', { file: 'protocol.js', type: 'text/javascript; charset=utf-8' }],
]);

function parseArgs(argv) {
  const out = { host: '127.0.0.1', port: 8080 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--port') {
      const n = Number(argv[++i]);
      if (!Number.isInteger(n) || n < 0 || n > 65535)
        throw new Error('--port 需要 0-65535 的整数');
      out.port = n;
    } else if (a === '--host') {
      out.host = String(argv[++i] || '');
    } else {
      throw new Error('未知参数: ' + a + '（用法: node owner/web/serve.js [--port 8080]）');
    }
  }
  if (!LOOPBACK_HOSTS.has(out.host))
    throw new Error('拒绝绑定非回环地址 ' + out.host +
      '：owner 配置含私密 topic，只能绑 127.0.0.1');
  return out;
}

function createServer(webDir, configOpts) {
  const dir = webDir || WEB_DIR;
  const cfgOpts = configOpts || {};
  return http.createServer((req, res) => {
    const send = (code, body, type, extra) => {
      res.writeHead(code, {
        'Content-Type': type || 'text/plain; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        ...(extra || {}),
      });
      res.end(req.method === 'HEAD' ? undefined : body);
    };
    if (req.method !== 'GET' && req.method !== 'HEAD')
      return send(405, 'method not allowed');
    // DNS-rebinding guard: a rebound hostname resolves to 127.0.0.1 but
    // still sends its own Host; only loopback Host values may read config.
    const host = String(req.headers.host || '').toLowerCase()
      .replace(/:\d+$/, '').replace(/^\[(.*)\]$/, '$1');
    if (!LOOPBACK_HOSTS.has(host))
      return send(403, 'forbidden host');
    let pathname;
    try {
      pathname = decodeURIComponent(new URL(req.url, 'http://127.0.0.1').pathname);
    } catch {
      return send(400, 'bad request');
    }
    // The one config file, read live: edits to
    // ~/.muse-bridge/owner.config.json take effect on refresh, and
    // member public keys are injected from keysDir at request time.
    if (pathname === '/config.local.json' || pathname === '/config.local.js') {
      let resolved, fileCfg, web;
      try {
        resolved = resolveOwnerConfig(cfgOpts);
        fileCfg = readOwnerConfigFile(resolved.path);
        // buildWebConfig refuses private material in public-key
        // fields; that refusal is a 500 with field-only wording,
        // never a crashed handler or a served copy of the material.
        if (fileCfg) web = buildWebConfig(fileCfg, cfgOpts);
      } catch (e) {
        return send(500, 'owner config error: ' + e.message,
          'text/plain; charset=utf-8', { 'Cache-Control': 'no-store' });
      }
      if (!fileCfg)
        return send(404, 'owner config not found: ' + resolved.path +
          '（把配置写到这一个文件，或运行 node owner/web/gen-config.js 迁移旧配置）',
          'text/plain; charset=utf-8', { 'Cache-Control': 'no-store' });
      if (pathname.endsWith('.js'))
        return send(200, 'window.MB_OWNER_CONFIG = ' +
          JSON.stringify(web) + ';\n',
          'text/javascript; charset=utf-8', { 'Cache-Control': 'no-store' });
      return send(200, JSON.stringify(web),
        'application/json; charset=utf-8', { 'Cache-Control': 'no-store' });
    }
    const entry = ALLOWLIST.get(pathname);
    if (!entry) return send(404, 'not found');
    // Allowlist names are fixed literals, so this join cannot traverse;
    // the resolve check is belt-and-braces against future edits.
    const filePath = path.resolve(dir, entry.file);
    if (!filePath.startsWith(path.resolve(dir) + path.sep))
      return send(404, 'not found');
    fs.readFile(filePath, (err, data) => {
      if (err) return send(404, 'not found');
      send(200, data, entry.type,
        entry.noStore ? { 'Cache-Control': 'no-store' } : undefined);
    });
  });
}

if (require.main === module) {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error('错误：' + e.message);
    process.exit(1);
  }
  const server = createServer();
  server.on('error', (e) => {
    console.error('错误：' + e.message);
    process.exit(1);
  });
  server.listen(opts.port, opts.host, () => {
    const addr = server.address();
    console.log('owner web 已启动（仅回环）: http://' +
      (addr.family === 'IPv6' ? '[' + addr.address + ']' : addr.address) +
      ':' + addr.port + '/');
    console.log('配置只读 ~/.muse-bridge/owner.config.json（MB_CONFIG 可覆盖），只对本机可见；Ctrl+C 停止。');
  });
}

module.exports = { createServer, parseArgs, ALLOWLIST, LOOPBACK_HOSTS };
