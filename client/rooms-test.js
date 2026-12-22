// rooms.js tests: MB_ROOMS parse, MB_ROOM fallback source,
// conflict hard error, shape/duplicate/limit guards.
'use strict';
const assert = require('assert');
const { parseRooms, MAX_ROOMS } = require('./rooms');
let pass = 0;
const ok = (name, fn) => { fn(); pass++; console.log('ok - ' + name); };

ok('none when neither set', () => {
  assert.deepStrictEqual(parseRooms({}), { source: 'none', rooms: [] });
  assert.deepStrictEqual(parseRooms({ MB_ROOM: '', MB_ROOMS: '  ' }),
    { source: 'none', rooms: [] });
});
ok('MB_ROOM fallback reports its source', () => {
  assert.deepStrictEqual(parseRooms({ MB_ROOM: 'muc-3' }),
    { source: 'MB_ROOM', rooms: ['muc-3'] });
});
ok('MB_ROOMS list parses in order', () => {
  assert.deepStrictEqual(
    parseRooms({ MB_ROOMS: 'muc-3, muc-chat-1' }),
    { source: 'MB_ROOMS', rooms: ['muc-3', 'muc-chat-1'] });
});
ok('both set is a hard conflict error', () => {
  assert.throws(() => parseRooms({ MB_ROOMS: 'a', MB_ROOM: 'b' }),
    /不能同时设置/);
});
ok('duplicate / empty / bad shape rejected', () => {
  assert.throws(() => parseRooms({ MB_ROOMS: 'a,a' }), /重复/);
  assert.throws(() => parseRooms({ MB_ROOMS: 'a,,b' }), /空房间名/);
  assert.throws(() => parseRooms({ MB_ROOMS: '../etc' }));
  assert.throws(() => parseRooms({ MB_ROOM: 'a b' }));
  assert.throws(() => parseRooms({ MB_ROOMS: 42 }), TypeError);
});
ok('room count capped', () => {
  const many = Array.from({ length: MAX_ROOMS + 1 },
    (_, i) => 'r' + i).join(',');
  assert.throws(() => parseRooms({ MB_ROOMS: many }), /上限/);
});
console.log('rooms-test: ' + pass + ' passed');
