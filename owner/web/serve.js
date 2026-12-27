#!/usr/bin/env node
// Local static server for the owner web viewer.
//
// Why not `npx serve owner/web` / `python3 -m http.server -d owner/web`?
// Those bind 0.0.0.0 by default, so anyone on the LAN could fetch
// config.local.json / config.local.js from this directory — and that
// config carries the private topic. This server therefore:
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
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
// pathname -> { file, type, noStore }
const ALLOWLIST = new Map([
  ['/', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/index.html', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/config.local.json', { file: 'config.local.json', type: 'application/json; charset=utf-8', noStore: true }],
  ['/config.local.js', { file: 'config.local.js', type: 'text/javascript; charset=utf-8', noStore: true }],
  ['/style.css', { file: 'style.css', type: 'text/css; charset=utf-8' }],
  ['/view.js', { file: 'view.js', type: 'text/javascript; charset=utf-8' }],
  ['/config.example.json', { file: 'config.example.json', type: 'application/json; charset=utf-8' }],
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
      '：owner/web 目录含带私密 topic 的 config.local，只能绑 127.0.0.1');
  return out;
}

function createServer(webDir) {
  const dir = webDir || WEB_DIR;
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
    console.log('config.local 只对本机可见；Ctrl+C 停止。');
  });
}

module.exports = { createServer, parseArgs, ALLOWLIST, LOOPBACK_HOSTS };
