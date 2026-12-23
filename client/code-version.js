// Aggregate code version for deployed-drift detection.
//
// codeVersion (daemon.js) covers only daemon.js itself; a sync that
// updates atomic.js/crypto.js/etc. while the daemon keeps running
// old modules was invisible to doctor. modulesVersion hashes every
// non-test client module (name + content, sorted) into one prefix.
//
// The daemon freezes the value at load time; doctor recomputes it
// from the repo copy beside it. Recomputing in the daemon per
// status call would read the already-synced files and hide drift.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function modulesVersion(dir = __dirname) {
  const h = crypto.createHash('sha256');
  const names = fs.readdirSync(dir)
    .filter((n) => n.endsWith('.js') && !n.endsWith('-test.js'))
    .sort();
  for (const n of names) {
    h.update(n); h.update('\0');
    h.update(fs.readFileSync(path.join(dir, n))); h.update('\0');
  }
  return h.digest('hex').slice(0, 12);
}

module.exports = { modulesVersion };
