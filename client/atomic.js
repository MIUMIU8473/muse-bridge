'use strict';
// Exclusive tmp creation for atomic state writes. A random suffix
// lowers predictability but is not an exclusivity guarantee: 'wx'
// refuses any existing tmp outright instead of following a
// pre-planted symlink or racing another writer onto the same name.
// On EEXIST retry with a fresh random name (bounded); other errors
// propagate to the caller, which owns the chmod/rename口径
// (log-and-land vs throw-and-keep-old differs per state file).
const crypto = require('crypto'), fs = require('fs');

function tmpName(file) {
  return file + '.tmp-' + process.pid + '-' +
    crypto.randomBytes(6).toString('hex');
}

// Write data to a fresh exclusive tmp next to file; returns tmp path.
function writeTmpExclusive(file, data, mode = 0o600, attempts = 3) {
  let lastErr;
  for (let i = 0; i < attempts; i++) {
    const tmp = tmpName(file);
    try {
      fs.writeFileSync(tmp, data, { mode, flag: 'wx' });
      return tmp;
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      lastErr = e; // name taken (pre-planted or raced): fresh name
    }
  }
  throw lastErr;
}

// Open a fresh exclusive tmp fd (caller writes/fsyncs/closes).
function openTmpExclusive(file, mode = 0o600, attempts = 3) {
  let lastErr;
  for (let i = 0; i < attempts; i++) {
    const tmp = tmpName(file);
    try {
      return { tmp, fd: fs.openSync(tmp, 'wx', mode) };
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      lastErr = e;
    }
  }
  throw lastErr;
}

module.exports = { writeTmpExclusive, openTmpExclusive };
