// Multi-room configuration parsing (spec v1, 2026-12-22).
//
//   MB_ROOMS   comma-separated room ids, e.g. "muc-3,muc-chat-1".
//              Each room keeps its own ring file
//              (<keysDir>/<room>-group.json), epoch and member set;
//              membership comes from the ring (S1 owner-signed
//              changes), not from env, so no per-room member list
//              is parsed here.
//   MB_ROOM    legacy single room. Used only when MB_ROOMS is
//              unset/empty (source reported as 'MB_ROOM' so status
//              can show the fallback explicitly — a single-room
//              fallback must never look like dual-room).
//   Both set   hard error (integrator decision 2026-12-22): a
//              conflict must fail loud, never silently pick one
//              and risk cross-room sends.
//
//   MB_ROOM_IDENTITIES
//              per-room identity (dual sign/verify, 2026-12-30):
//              "muc-3:lua,muc-chat-1:mua" — group send/verify,
//              distribution wraps and presence in a room use that
//              room's identity key set; rooms not listed fall back
//              to MB_SELF. Pairwise accepts every listed identity.
//              Unknown rooms / duplicates / bad shapes fail loud:
//              a typo must never silently sign with the wrong keys.
//
// Room ids share the member-name shape (checkName). Duplicates,
// empty entries and non-string values are config errors.
'use strict';
const { checkName } = require('./crypto');

const MAX_ROOMS = 16;

function parseRooms(env) {
  if (!env || typeof env !== 'object' || Array.isArray(env))
    throw new TypeError('parseRooms env 必须是对象');
  const roomsRaw = env.MB_ROOMS;
  const roomRaw = env.MB_ROOM;
  if (roomsRaw !== undefined && roomsRaw !== '' &&
      typeof roomsRaw !== 'string')
    throw new TypeError('MB_ROOMS 必须是字符串');
  if (roomRaw !== undefined && roomRaw !== '' &&
      typeof roomRaw !== 'string')
    throw new TypeError('MB_ROOM 必须是字符串');
  const hasRooms = typeof roomsRaw === 'string' && roomsRaw.trim() !== '';
  const hasRoom = typeof roomRaw === 'string' && roomRaw.trim() !== '';
  if (hasRooms && hasRoom)
    throw new Error('MB_ROOMS 与 MB_ROOM 不能同时设置（冲突报错防串房：只保留一个）');
  if (!hasRooms && !hasRoom) return { source: 'none', rooms: [] };
  if (hasRoom) {
    const id = roomRaw.trim();
    checkName(id);
    return { source: 'MB_ROOM', rooms: [id] };
  }
  const parts = roomsRaw.split(',');
  if (parts.length > MAX_ROOMS)
    throw new Error('MB_ROOMS 房间数超过上限 ' + MAX_ROOMS);
  const rooms = [];
  for (const part of parts) {
    const id = part.trim();
    if (!id) throw new Error('MB_ROOMS 含空房间名');
    checkName(id);
    if (rooms.includes(id))
      throw new Error('MB_ROOMS 含重复房间：' + id);
    rooms.push(id);
  }
  return { source: 'MB_ROOMS', rooms };
}

// Returns a Map room -> identity (empty when unset). When `rooms`
// is given, every named room must be configured — an identity for
// an unconfigured room is a typo that would otherwise do nothing
// while the operator believes dual identity is active.
function parseRoomIdentities(env, rooms) {
  if (!env || typeof env !== 'object' || Array.isArray(env))
    throw new TypeError('parseRoomIdentities env 必须是对象');
  const raw = env.MB_ROOM_IDENTITIES;
  const out = new Map();
  if (raw === undefined || raw === '') return out;
  if (typeof raw !== 'string')
    throw new TypeError('MB_ROOM_IDENTITIES 必须是字符串');
  if (!raw.trim()) return out;
  for (const part of raw.split(',')) {
    const entry = part.trim();
    if (!entry) throw new Error('MB_ROOM_IDENTITIES 含空条目');
    const idx = entry.indexOf(':');
    if (idx <= 0 || idx !== entry.lastIndexOf(':') ||
        idx === entry.length - 1)
      throw new Error('MB_ROOM_IDENTITIES 条目须为 room:identity：' + entry);
    const room = entry.slice(0, idx).trim();
    const identity = entry.slice(idx + 1).trim();
    checkName(room);
    checkName(identity);
    if (out.has(room))
      throw new Error('MB_ROOM_IDENTITIES 含重复房间：' + room);
    if (Array.isArray(rooms) && !rooms.includes(room))
      throw new Error('MB_ROOM_IDENTITIES 房间未配置：' + room);
    out.set(room, identity);
  }
  return out;
}

module.exports = { parseRooms, parseRoomIdentities, MAX_ROOMS };
