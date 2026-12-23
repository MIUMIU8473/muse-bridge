// code-version.js tests: aggregate hash covers non-test modules,
// ignores test files, changes when a module changes.
'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { modulesVersion } = require('./code-version');
let pass = 0;
const ok = (name, fn) => { fn(); pass++; console.log('ok - ' + name); };

ok('repo aggregate is a 12-hex prefix and stable', () => {
  assert.match(modulesVersion(), /^[0-9a-f]{12}$/);
  assert.strictEqual(modulesVersion(), modulesVersion());
});
ok('module change flips aggregate, test file does not', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-codever-'));
  try {
    fs.writeFileSync(path.join(dir, 'a.js'), 'one');
    fs.writeFileSync(path.join(dir, 'b.js'), 'two');
    const v1 = modulesVersion(dir);
    fs.writeFileSync(path.join(dir, 'a-test.js'), 'test only');
    assert.strictEqual(modulesVersion(dir), v1);
    fs.writeFileSync(path.join(dir, 'b.js'), 'two!');
    assert.notStrictEqual(modulesVersion(dir), v1);
    // rename also counts: name is part of the hash input
    const v2 = modulesVersion(dir);
    fs.renameSync(path.join(dir, 'b.js'), path.join(dir, 'c.js'));
    assert.notStrictEqual(modulesVersion(dir), v2);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
console.log(`code-version-test: ${pass} passed`);
