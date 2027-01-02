/* Owner viewer protocol layer: WebCrypto wire format, group
   distribution/resync, presence verify and broker/topic checks,
   extracted verbatim from index.html; no DOM, no network, no key
   persistence. Loaded as a classic script before the inline app
   script, which consumes the MB global. Keep index.html, style.css,
   view.js and protocol.js together when copying the viewer. */
/* ===== muse-bridge web crypto (same wire format as client/crypto.js) ===== */
/* MB-CRYPTO-BEGIN */
const MB = (() => {
  const subtle = (globalThis.crypto && globalThis.crypto.subtle) || null;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function bytesToB64(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let out = '';
    for (let i = 0; i < arr.length; i += 3) {
      const a = arr[i], b = i + 1 < arr.length ? arr[i + 1] : 0, c = i + 2 < arr.length ? arr[i + 2] : 0;
      out += B64_CHARS[a >> 2] + B64_CHARS[((a & 3) << 4) | (b >> 4)] +
        (i + 1 < arr.length ? B64_CHARS[((b & 15) << 2) | (c >> 6)] : '=') +
        (i + 2 < arr.length ? B64_CHARS[c & 63] : '=');
    }
    return out;
  }
  function spkiToPem(spkiBuf) {
    const b64 = bytesToB64(new Uint8Array(spkiBuf));
    const lines = b64.match(/.{1,64}/g) || [];
    return '-----BEGIN PUBLIC KEY-----\n' + lines.join('\n') + '\n-----END PUBLIC KEY-----\n';
  }
  function pemToBytes(pem) {
    const body = String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    if (!body) throw new Error('empty PEM');
    return b64ToBytes(body);
  }
  // SPKI/PKCS8 DER for X25519 and Ed25519 ends with the 32 raw key bytes.
  function rawKeyBytes(pem) {
    const der = pemToBytes(pem);
    if (der.length < 32) throw new Error('key too short');
    return der.slice(der.length - 32);
  }
  async function importOwnerPrivate(pem) {
    // PKCS8 import keeps the key non-extractable inside WebCrypto.
    return subtle.importKey('pkcs8', pemToBytes(pem), { name: 'X25519' }, false, ['deriveBits']);
  }
  async function importOwnerEdPrivate(pem) {
    return subtle.importKey('pkcs8', pemToBytes(pem), { name: 'Ed25519' }, false, ['sign']);
  }
  async function hkdfAesKey(sharedBits, info, usages) {
    const base = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    return subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(info) },
      base, { name: 'AES-GCM', length: 256 }, false, usages || ['decrypt']);
  }
  async function aesGcmEncrypt(key, plainBytes, aadBytes) {
    const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const params = { name: 'AES-GCM', iv: nonce };
    if (aadBytes) params.additionalData = aadBytes;
    const out = new Uint8Array(await subtle.encrypt(params, key, plainBytes));
    const ct = out.slice(0, out.length - 16);
    const tag = out.slice(out.length - 16);
    return { nonce_b64: bytesToB64(nonce), ciphertext_b64: bytesToB64(ct), tag_b64: bytesToB64(tag) };
  }
  async function aesGcmDecrypt(key, nonceB64, ciphertextB64, tagB64, aadBytes) {
    const ct = b64ToBytes(ciphertextB64);
    const tag = b64ToBytes(tagB64);
    const joined = new Uint8Array(ct.length + tag.length); // WebCrypto wants ct||tag
    joined.set(ct); joined.set(tag, ct.length);
    const params = { name: 'AES-GCM', iv: b64ToBytes(nonceB64) };
    if (aadBytes) params.additionalData = aadBytes;
    const plain = await subtle.decrypt(params, key, joined);
    return new Uint8Array(plain);
  }
  async function verifySignature(payload, senderEd25519Pem) {
    const { sig_b64, ...unsigned } = payload;
    if (!sig_b64) throw new Error('missing signature');
    const pub = await subtle.importKey('raw', rawKeyBytes(senderEd25519Pem),
      { name: 'Ed25519' }, false, ['verify']);
    const ok = await subtle.verify({ name: 'Ed25519' }, pub,
      b64ToBytes(sig_b64), enc.encode(JSON.stringify(unsigned)));
    if (!ok) throw new Error('signature verify failed');
  }
  async function sharedSecret(ownerPriv, ephemeralPublicPem) {
    const eph = await subtle.importKey('raw', rawKeyBytes(ephemeralPublicPem),
      { name: 'X25519' }, false, []);
    return subtle.deriveBits({ name: 'X25519', public: eph }, ownerPriv, 256);
  }
  // Multi-recipient payload: unwrap owner's copy of the message key, decrypt.
  async function decryptMulti(payload, ownerPriv, ownerName) {
    const wrap = payload.wraps && payload.wraps[ownerName];
    if (!wrap) return null; // not addressed to owner
    const kek = await hkdfAesKey(
      await sharedSecret(ownerPriv, wrap.ephemeral_public_pem), 'muse-bridge-v1-wrap');
    const msgKeyBytes = await aesGcmDecrypt(kek, wrap.nonce_b64, wrap.wrapped_key_b64, wrap.tag_b64);
    const msgKey = await subtle.importKey('raw', msgKeyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
    const plain = await aesGcmDecrypt(msgKey, payload.nonce_b64, payload.ciphertext_b64, payload.tag_b64);
    return dec.decode(plain);
  }
  // Pairwise payload addressed to the owner.
  async function decryptPairwise(payload, ownerPriv) {
    const key = await hkdfAesKey(
      await sharedSecret(ownerPriv, payload.ephemeral_public_pem), 'muse-bridge-v1');
    const plain = await aesGcmDecrypt(key, payload.nonce_b64, payload.ciphertext_b64, payload.tag_b64);
    return dec.decode(plain);
  }
  // --- groupwire rooms (PROTOCOL §8), same wire format as client/group.js.
  // Ring state lives in page memory only: epoch -> non-extractable AES key.
  const GROUP_REASONS = ['init', 'join', 'leave', 'periodic', 'compromise'];
  const NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;
  function createGroupState(room, approvedMembers) {
    if (room === '-' || !NAME_RE.test(room || '')) throw new Error('房间名不合法：' + room);
    const approved = approvedMembers && approvedMembers.length
      ? [...new Set(approvedMembers)] : null;
    if (approved) for (const n of approved)
      if (!NAME_RE.test(n)) throw new Error('成员名不合法：' + n);
    return { room, approved, keys: new Map(), currentEpoch: 0, members: [],
             prevMembers: [], memberHistory: [...(approved || [])],
             closed: false };
  }
  const MAX_ROOMS = 16; // mirrors client/rooms.js
  // Room list input mirrors MB_ROOMS parsing: comma-separated,
  // duplicates/empty entries/over-limit are config errors, never
  // silently dropped (a dropped room looks like an empty room).
  function parseRoomList(text) {
    if (text === undefined || text === null || String(text).trim() === '')
      return [];
    const parts = String(text).split(',');
    if (parts.length > MAX_ROOMS)
      throw new Error('房间数超过上限 ' + MAX_ROOMS);
    const rooms = [];
    for (const part of parts) {
      const id = part.trim();
      if (!id) throw new Error('房间名单含空房间名');
      if (id === '-' || !NAME_RE.test(id))
        throw new Error('房间名不合法：' + id);
      if (rooms.includes(id)) throw new Error('房间名单含重复房间：' + id);
      rooms.push(id);
    }
    return rooms;
  }
  // Approved members are per-room: one shared list across rooms
  // would let a member of room A pass room B's approved check
  // (union weakening), so a plain array is only accepted for a
  // single room; multi-room callers pass a Map/object keyed by room.
  function parseRoomMembers(text, rooms, ownerName) {
    const list = rooms || [];
    const out = new Map(list.map((r) => [r, null]));
    const raw = String(text || '').trim();
    if (!raw) return out;
    const parseNames = (part, room) => {
      const names = part.split(',').map((x) => x.trim()).filter(Boolean);
      if (!names.length) throw new Error('房间 ' + room + ' 成员名单为空');
      for (const n of names)
        if (!NAME_RE.test(n)) throw new Error('成员名不合法：' + n);
      if (ownerName && !names.includes(ownerName))
        throw new Error('房间 ' + room + ' 成员名单必须包含你自己（' +
          ownerName + '）');
      return [...new Set(names)];
    };
    if (!raw.includes('=') && !raw.includes(';')) {
      if (list.length > 1)
        throw new Error('多房间必须按房填写成员名单（如 ' + list[0] +
          '=miumiu,owner;' + list[1] + '=taotao,owner）；' +
          '共用一份名单会弱化各房隔离');
      if (list.length === 1) out.set(list[0], parseNames(raw, list[0]));
      return out;
    }
    for (const section of raw.split(';')) {
      const eq = section.indexOf('=');
      if (eq < 0) throw new Error('成员名单须按房填写（room=成员,成员）');
      const room = section.slice(0, eq).trim();
      if (!out.has(room))
        throw new Error('成员名单含未配置房间：' + room);
      if (out.get(room)) throw new Error('成员名单重复房间：' + room);
      out.set(room, parseNames(section.slice(eq + 1), room));
    }
    return out;
  }
  function createGroupStates(rooms, approvedMembers) {
    const list = rooms || [];
    if (Array.isArray(approvedMembers) && list.length > 1)
      throw new Error('多房间 approved 名单必须按房提供，共用名单会弱化隔离');
    const states = new Map();
    for (const room of list) {
      const approved = approvedMembers instanceof Map
        ? approvedMembers.get(room)
        : approvedMembers && !Array.isArray(approvedMembers)
          ? approvedMembers[room] : approvedMembers;
      states.set(room, createGroupState(room, approved));
    }
    return states;
  }
  // Disconnect / room removal: drop that room's ring keys, epoch and
  // member list so decrypted state does not linger in page memory.
  function clearGroupStates(states, room) {
    const clearOne = (st) => { if (!st) return;
      st.keys.clear(); st.currentEpoch = 0; st.members = [];
      st.prevMembers = []; st.memberHistory = [...(st.approved || [])];
      st.approvedStale = false;
      st.closed = false; };
    if (room) { clearOne(states.get(room)); states.delete(room); }
    else for (const st of states.values()) clearOne(st);
  }
  async function unwrapGroupKey(wrap, ownerPriv) {
    const kek = await hkdfAesKey(
      await sharedSecret(ownerPriv, wrap.ephemeral_public_pem), 'muse-bridge-v1-wrap');
    const keyBytes = await aesGcmDecrypt(kek, wrap.nonce_b64, wrap.wrapped_key_b64, wrap.tag_b64);
    if (keyBytes.length !== 32) throw new Error('unwrapped group key is not 32 bytes');
    return subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }
  async function wrapKeyForRecipient(msgKeyBytes, recipientX25519Pem) {
    const eph = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const ephSpki = await subtle.exportKey('spki', eph.publicKey);
    const shared = await sharedSecret(eph.privateKey, recipientX25519Pem);
    const kek = await hkdfAesKey(shared, 'muse-bridge-v1-wrap', ['encrypt']);
    const wrapped = await aesGcmEncrypt(kek, msgKeyBytes);
    return {
      ephemeral_public_pem: spkiToPem(ephSpki),
      nonce_b64: wrapped.nonce_b64,
      wrapped_key_b64: wrapped.ciphertext_b64,
      tag_b64: wrapped.tag_b64,
    };
  }
  async function encryptForRecipients(plainText, ownerEdPriv, from, recipientsObj, meta) {
    const entries = Object.entries(recipientsObj || {});
    if (!entries.length) throw new Error('请至少选择一个接收人');
    const msgKeyBytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const msgKey = await subtle.importKey('raw', msgKeyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
    const encrypted = await aesGcmEncrypt(msgKey, enc.encode(plainText));
    const wraps = {};
    for (const [name, x25519Pem] of entries) {
      wraps[name] = await wrapKeyForRecipient(msgKeyBytes, x25519Pem);
    }
    const bind = {};
    if (meta && meta.id) bind.mid = meta.id;
    if (meta && meta.ts) bind.mts = meta.ts;
    const out = {
      v: 1,
      alg: 'multi-recipient AES-256-GCM + X25519 key wrap; Ed25519 signature',
      from,
      ...bind,
      nonce_b64: encrypted.nonce_b64,
      ciphertext_b64: encrypted.ciphertext_b64,
      tag_b64: encrypted.tag_b64,
      wraps,
    };
    const sigBuf = await subtle.sign({ name: 'Ed25519' }, ownerEdPriv, enc.encode(JSON.stringify(out)));
    out.sig_b64 = bytesToB64(new Uint8Array(sigBuf));
    const wire = 'payload=' + JSON.stringify(out);
    if (wire.length > 1024 * 1024) throw new Error('消息体积超过 1MB 上限');
    return wire;
  }
  async function encryptGroupMessage(groupState, plainText, ownerEdPriv, from, meta) {
    if (!groupState || !groupState.currentEpoch) {
      throw new Error('房间 ' + (groupState ? groupState.room : '?') + ' 尚未收到群密钥（请 agent 轮换一次后再发群消息）');
    }
    const epoch = groupState.currentEpoch;
    const key = groupState.keys.get(epoch);
    if (!key) throw new Error('房间 ' + groupState.room + ' 缺少 epoch ' + epoch + ' 密钥');
    if (!Array.isArray(groupState.members) || !groupState.members.includes(from)) {
      throw new Error('你（' + from + '）不在房间 ' + groupState.room + ' 当前 epoch 成员列表中');
    }
    const aad = enc.encode(JSON.stringify(['muse-bridge-group-v1', groupState.room, epoch, from]));
    const encrypted = await aesGcmEncrypt(key, enc.encode(plainText), aad);
    const out = {
      v: 1,
      kind: 'group-msg',
      room: groupState.room,
      epoch,
      from,
      ...(meta && meta.id ? { mid: meta.id, mts: meta.ts || new Date().toISOString() } : {}),
      nonce_b64: encrypted.nonce_b64,
      ciphertext_b64: encrypted.ciphertext_b64,
      tag_b64: encrypted.tag_b64,
    };
    const sigBuf = await subtle.sign({ name: 'Ed25519' }, ownerEdPriv, enc.encode(JSON.stringify(out)));
    out.sig_b64 = bytesToB64(new Uint8Array(sigBuf));
    const wire = 'payload=' + JSON.stringify(out);
    if (wire.length > 1024 * 1024) throw new Error('消息体积超过 1MB 上限');
    return { wire, epoch, room: groupState.room };
  }
  // --- owner one-click rotate / close room (Bibby batch 2026-12-24).
  // Same wire format as client/group.js rotateGroupKey +
  // signMemberChange: the web page generates the next epoch key,
  // wraps it per member, signs the distribution (and, for a member
  // change, the plaintext member-change statement) with the owner
  // Ed25519 key, and publishes it; members apply / auto-leave with
  // no manual run. Private keys stay in page memory only.
  function memberChangeStatement(o) {
    const prev = [...o.prevMembers].sort(), next = [...o.members].sort();
    // Canonical form (auth-chain slice 2, mirrors client/group.js):
    // fixed field order, fingerprints keys sorted, so a swap
    // (added=zzz, removed=aaa) signs the same bytes everywhere.
    const fingerprints = {};
    const fps = o.fingerprints || {};
    for (const k of Object.keys(fps).sort()) fingerprints[k] = fps[k];
    return {
      v: 1, kind: 'member-change', room: o.room, epoch: o.epoch,
      reason: o.reason, prevMembers: prev, members: next,
      added: next.filter((n) => !prev.includes(n)),
      removed: prev.filter((n) => !next.includes(n)),
      fingerprints,
    };
  }
  // Human-readable plaintext the owner reads before signing; mirrors
  // client/group.js formatMemberChangeRequest.
  function formatMemberChangeRequest(stmt) {
    const fp = (n) => (stmt.fingerprints && stmt.fingerprints[n]) || '未提供';
    const lines = [
      '成员变更签名请求（请看清明文再签，不盲签哈希）',
      '房间: ' + stmt.room + '  新 epoch: ' + stmt.epoch +
        '  原因: ' + stmt.reason,
      '变更前成员: ' + stmt.prevMembers.join(', '),
      '变更后成员: ' + stmt.members.join(', '),
      '新增: ' + (stmt.added.join(', ') || '无'),
      '移除: ' + (stmt.removed.join(', ') || '无'),
    ];
    for (const n of stmt.added) lines.push('新增成员指纹 ' + n + ': ' + fp(n));
    for (const n of stmt.removed) lines.push('移除成员指纹 ' + n + ': ' + fp(n));
    return lines.join('\n');
  }
  async function signMemberChange(stmt, ownerEdPriv) {
    const sigBuf = await subtle.sign({ name: 'Ed25519' }, ownerEdPriv,
      enc.encode(JSON.stringify(stmt)));
    return { ...stmt, sig_b64: bytesToB64(new Uint8Array(sigBuf)) };
  }
  // Canonical join fingerprint, same domain/format as
  // client/join.js fingerprintOf: domain-separated SHA-256 over
  // both public keys' SPKI DER, Ed25519 first, length-prefixed.
  async function fingerprintOf(publicKeys) {
    if (!publicKeys || typeof publicKeys.ed25519 !== 'string' ||
        typeof publicKeys.x25519 !== 'string')
      throw new Error('join fingerprint needs ed25519 + x25519 public keys');
    if (/PRIVATE KEY/.test(publicKeys.ed25519) ||
        /PRIVATE KEY/.test(publicKeys.x25519))
      throw new Error('join fingerprint needs public keys, not private keys');
    const parts = [enc.encode('muse-bridge-join-fingerprint-v1\0')];
    for (const [type, pem] of [['ed25519', publicKeys.ed25519],
                               ['x25519', publicKeys.x25519]]) {
      const der = pemToBytes(pem);
      const len = new Uint8Array(4);
      new DataView(len.buffer).setUint32(0, der.length);
      parts.push(enc.encode(type + '\0'), len, der);
    }
    const total = parts.reduce((n, p) => n + p.length, 0);
    const joined = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { joined.set(p, off); off += p.length; }
    const digest = await subtle.digest('SHA-256', joined);
    return [...new Uint8Array(digest)]
      .map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  // memberKeys: Map name->{x25519,ed25519} (activeCtx.members plus
  // ownerPub under the owner name). Returns the x25519 PEM or null.
  function memberEntry(memberKeys, name) {
    // Duck-typed Map check: instanceof fails across realms.
    return memberKeys && typeof memberKeys.get === 'function'
      ? memberKeys.get(name) : memberKeys && memberKeys[name];
  }
  function memberX25519(memberKeys, name) {
    const entry = memberEntry(memberKeys, name);
    if (!entry) return null;
    return typeof entry === 'string' ? entry : entry.x25519 || null;
  }
  function roomActionPlan(groupState, ownerName, kind, opts) {
    const o = opts || {};
    const verb = { close: '关闭', add: '加成员', remove: '移除成员',
      swap: '换成员ID' }[kind] || '轮换';
    if (!groupState || !groupState.currentEpoch)
      throw new Error('房间 ' + (groupState ? groupState.room : '?') +
        ' 尚未收到群密钥，无法' + verb + '（等分发到达后再试）');
    if (groupState.closed)
      throw new Error('房间 ' + groupState.room + ' 已关闭');
    const members = [...(groupState.members || [])].sort();
    if (!members.includes(ownerName))
      throw new Error('你（' + ownerName + '）不在房间 ' +
        groupState.room + ' 当前成员列表中');
    const epoch = groupState.currentEpoch + 1;
    if (kind === 'rotate')
      return { kind, room: groupState.room,
        prevEpoch: groupState.currentEpoch, epoch,
        prevMembers: members, members, added: [], removed: [] };
    if (kind !== 'close' && kind !== 'add' && kind !== 'remove' &&
        kind !== 'swap')
      throw new Error('未知房间操作：' + kind);
    // Member-table changes are owner-signed (S1): protocol owner
    // name is literally 'owner' (client/group.js OWNER_NAME), a
    // differently-named owner would be rejected by checkOwnerAuth.
    if (ownerName !== 'owner')
      throw new Error(verb + '要求 owner 名为 owner（当前为 ' +
        ownerName + '），成员端会拒绝该成员变更');
    if (kind === 'close') {
      const removed = members.filter((n) => n !== ownerName);
      if (!removed.length)
        throw new Error('房间 ' + groupState.room + ' 只剩 owner，无需关闭');
      return { kind, room: groupState.room,
        prevEpoch: groupState.currentEpoch, epoch,
        prevMembers: members, members: [ownerName],
        added: [], removed };
    }
    const member = typeof o.member === 'string' ? o.member.trim() : '';
    if (!member || member === '-' || !NAME_RE.test(member))
      throw new Error('成员名不合法：' + (o.member || '（空）'));
    if (kind === 'swap') {
      // Atomic ID rename: one owner-signed statement carries both
      // added=[new] and removed=[old] in a single epoch, so the
      // room never sits in a half-renamed table. member is the new
      // ID, o.replace is the old ID leaving the table.
      const old = typeof o.replace === 'string' ? o.replace.trim() : '';
      if (!old || old === '-' || !NAME_RE.test(old))
        throw new Error('成员名不合法：' + (o.replace || '（空）'));
      if (old === ownerName)
        throw new Error('不能移除 owner 本人');
      if (!members.includes(old))
        throw new Error(old + ' 不在房间 ' + groupState.room +
          ' 当前成员列表中');
      if (members.includes(member))
        throw new Error(member + ' 已在房间 ' + groupState.room +
          ' 成员列表中，无需重复添加');
      const expected = typeof o.expectedFingerprint === 'string'
        ? o.expectedFingerprint.trim().toLowerCase() : '';
      if (expected && !/^[0-9a-f]{64}$/.test(expected))
        throw new Error('核对指纹必须是 64 位十六进制（当前 ' +
          expected.length + ' 位），未发送任何分发');
      return { kind, room: groupState.room,
        prevEpoch: groupState.currentEpoch, epoch,
        prevMembers: members,
        members: members.filter((n) => n !== old)
          .concat(member).sort(),
        added: [member], removed: [old],
        ...(expected ? { expectedFingerprint: expected } : {}) };
    }
    if (kind === 'add') {
      if (members.includes(member))
        throw new Error(member + ' 已在房间 ' + groupState.room +
          ' 成员列表中，无需重复添加');
      const expected = typeof o.expectedFingerprint === 'string'
        ? o.expectedFingerprint.trim().toLowerCase() : '';
      if (expected && !/^[0-9a-f]{64}$/.test(expected))
        throw new Error('核对指纹必须是 64 位十六进制（当前 ' +
          expected.length + ' 位），未发送任何分发');
      return { kind, room: groupState.room,
        prevEpoch: groupState.currentEpoch, epoch,
        prevMembers: members,
        members: [...members, member].sort(),
        added: [member], removed: [],
        ...(expected ? { expectedFingerprint: expected } : {}) };
    }
    // remove
    if (member === ownerName)
      throw new Error('不能移除 owner 本人');
    if (!members.includes(member))
      throw new Error(member + ' 不在房间 ' + groupState.room +
        ' 当前成员列表中');
    if (members.length <= 2)
      throw new Error('房间 ' + groupState.room +
        ' 只剩 owner 与 ' + member + '，移除请用「关闭房间」');
    return { kind, room: groupState.room,
      prevEpoch: groupState.currentEpoch, epoch,
      prevMembers: members,
      members: members.filter((n) => n !== member),
      added: [], removed: [member] };
  }
  // Build (but do not publish/install) a signed group-key
  // distribution for plan. Fails listing every member whose x25519
  // public key is missing, before generating anything publishable.
  async function buildRoomDistribution(plan, opts) {
    const o = opts || {};
    const missing = plan.members.filter(
      (n) => !memberX25519(o.memberKeys, n));
    if (missing.length)
      throw new Error('缺少以下成员的 X25519 公钥，未发送任何分发：' +
        missing.join(', ') +
        (missing.includes(o.from)
          ? '（owner 公钥需在配置 ownerPub 中）' : ''));
    if (!o.ownerEdPriv) throw new Error('缺少主人 Ed25519 私钥，无法签名');
    let ownerAuth = null;
    // Swap must be 'leave', not 'join': the removed old seat only
    // auto-leaves (tombstones its ring) on reason 'leave'
    // (client/group.js applyGroupKey); 'join' would leave it
    // throwing not-a-member with old epoch keys still live.
    const reason = plan.kind === 'add' ? 'join'
      : (plan.kind === 'close' || plan.kind === 'remove' ||
         plan.kind === 'swap') ? 'leave'
      : 'periodic';
    if (reason !== 'periodic') {
      // Owner-signed member change (S1): fingerprints of added and
      // removed members go into the plaintext statement the owner
      // confirms before signing. An added member without both
      // public keys, or whose fingerprint differs from the expected
      // one the owner pasted for checking, aborts before signing.
      const fingerprints = {};
      for (const n of [...(plan.added || []), ...(plan.removed || [])]) {
        const entry = memberEntry(o.memberKeys, n);
        if (entry && entry.ed25519 && entry.x25519) {
          try { fingerprints[n] = await fingerprintOf(entry); }
          catch { /* handled below for added members */ }
        }
      }
      for (const n of plan.added || []) {
        if (!fingerprints[n])
          throw new Error('新增成员 ' + n +
            ' 缺少完整公钥（x25519+ed25519），无法核对指纹，未发送任何分发');
        if (plan.expectedFingerprint &&
            fingerprints[n] !== plan.expectedFingerprint)
          throw new Error('新增成员 ' + n + ' 指纹与核对指纹不一致：' +
            '导入公钥指纹 ' + fingerprints[n] +
            '，核对指纹 ' + plan.expectedFingerprint +
            '，未发送任何分发');
      }
      // Swap signs away the old ID in the same statement, so its
      // fingerprint must be in the plaintext too -- never silently
      // omitted just because the old public keys were not imported
      // (Lua review note on #503). Plain remove/close keep the
      // legacy best-effort behaviour.
      if (plan.kind === 'swap')
        for (const n of plan.removed || [])
          if (!fingerprints[n])
            throw new Error('被换掉的旧成员 ' + n +
              ' 缺少完整公钥（x25519+ed25519），无法在明文里列出其指纹，' +
              '未发送任何分发；请先导入旧ID公钥 JSON 并重新连接');
      const stmt = memberChangeStatement({
        room: plan.room, epoch: plan.epoch, reason,
        prevMembers: plan.prevMembers, members: plan.members,
        fingerprints });
      ownerAuth = await signMemberChange(stmt, o.ownerEdPriv);
      plan.statement = stmt;
    }
    const keyBytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const wraps = {};
    for (const name of plan.members)
      wraps[name] = await wrapKeyForRecipient(
        keyBytes, memberX25519(o.memberKeys, name));
    const out = {
      v: 1, kind: 'group-key', room: plan.room, epoch: plan.epoch,
      from: o.from, ...(o.id ? { mid: o.id } : {}),
      members: [...plan.members],
      reason,
      ts: o.ts || new Date().toISOString(), wraps,
      ...(ownerAuth ? { ownerAuth } : {}),
    };
    const sigBuf = await subtle.sign({ name: 'Ed25519' }, o.ownerEdPriv,
      enc.encode(JSON.stringify(out)));
    out.sig_b64 = bytesToB64(new Uint8Array(sigBuf));
    const wire = 'payload=' + JSON.stringify(out);
    if (wire.length > 1024 * 1024)
      throw new Error('分发体积超过 1MB 上限，未发送');
    return { wire, epoch: plan.epoch, members: [...plan.members],
             keyBytes, ownerAuth };
  }
  // Install a locally-built distribution after publish succeeds
  // (publish-then-install: a failed publish must not advance the
  // local epoch past the members). Keeps last 3 epoch keys so
  // in-flight old-epoch messages/ACKs still decrypt after close.
  // Union of every member table seen this session (bounded): after a
  // rename (add new IDs, then remove old IDs step by step) an old-ID
  // ack/read under its old epoch must still attach to the message
  // lights; prevMembers alone only remembers the last step, so the
  // first removed old ID's receipts were refused as unapproved.
  function noteMemberHistory(group, names) {
    if (!Array.isArray(group.memberHistory)) group.memberHistory = [];
    for (const n of names || [])
      if (n && !group.memberHistory.includes(n) &&
          group.memberHistory.length < 256) group.memberHistory.push(n);
  }
  async function installLocalGroupKey(groupState, dist, opts) {
    const key = await subtle.importKey('raw', dist.keyBytes,
      { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    dist.keyBytes.fill(0);
    if (opts?.isCurrent && !opts.isCurrent()) return null;
    if (dist.epoch <= groupState.currentEpoch)
      return dist.epoch === groupState.currentEpoch
        ? { epoch: dist.epoch, members: groupState.members } : null;
    groupState.keys.set(dist.epoch, key);
    noteMemberHistory(groupState,
      [...(groupState.members || []), ...(dist.members || [])]);
    groupState.prevMembers = [...(groupState.members || [])];
    groupState.currentEpoch = dist.epoch;
    groupState.members = [...dist.members].sort();
    groupState.approvedStale = false;
    groupState.closed = !!(opts && opts.closed);
    const floor = groupState.currentEpoch - 2;
    for (const e of [...groupState.keys.keys()])
      if (e < floor) groupState.keys.delete(e);
    return { epoch: dist.epoch, members: groupState.members };
  }
  function checkGroupCommon(payload, envelope, group) {
    if (payload.v !== 1) throw new Error('unsupported payload version');
    if (payload.room !== group.room) throw new Error('group room mismatch: ' + payload.room);
    if (payload.from !== envelope.from) throw new Error('group from mismatch');
    if (payload.mid !== undefined && envelope.id && payload.mid !== envelope.id)
      throw new Error('group mid mismatch');
    if (!Number.isInteger(payload.epoch) || payload.epoch < 1)
      throw new Error('invalid epoch: ' + payload.epoch);
    // Approved senders: ring members once joined, else the configured
    // list; with neither, any sender whose public key was imported.
    // Exception: a removed/renamed member's ack/read under the old
    // epoch — memberHistory (every table seen, not just the last
    // prevMembers step) + older epoch passes here, and
    // decryptGroupMsg then requires the inner type to be exactly
    // 'ack' or 'read', so messages from them stay refused while
    // their receipts still light the delivery dots.
    // Resync may install the current key before any member table is
    // known (members empty): fall back to the configured approved
    // list, else imported-key signature checks alone gate senders.
    // Exception: a verified resync response from a responder outside
    // the configured list proves that list stale (rename: config
    // still names old IDs, responder uses a new ID whose public key
    // the owner imported and whose signature decryptForOwner already
    // verified). approvedStale then drops the config list as a
    // sender gate until a distribution installs a real member
    // table; applyGroupKey still requires an owner-signed
    // member-change for members outside the stale list, so a member
    // cannot self-add through this opening.
    const approved = group.currentEpoch && group.members.length
      ? group.members
      : group.approvedStale ? null : group.approved;
    const removedAck = payload.kind === 'group-msg' &&
      Number.isInteger(payload.epoch) &&
      payload.epoch < group.currentEpoch &&
      ((Array.isArray(group.prevMembers) &&
        group.prevMembers.includes(envelope.from)) ||
       (Array.isArray(group.memberHistory) &&
        group.memberHistory.includes(envelope.from)));
    if (approved && !approved.includes(envelope.from) && !removedAck)
      throw new Error('sender not an approved room member: ' + envelope.from);
    return removedAck && !(approved && approved.includes(envelope.from));
  }
  async function applyGroupKey(payload, envelope, ownerPriv, ownerName, group, isCurrent, members) {
    checkGroupCommon(payload, envelope, group);
    if (!GROUP_REASONS.includes(payload.reason))
      throw new Error('invalid rotation reason: ' + payload.reason);
    if (!Array.isArray(payload.members) || !payload.members.length)
      throw new Error('group-key missing members');
    for (const n of payload.members)
      if (!NAME_RE.test(n || '')) throw new Error('invalid member name: ' + n);
    if (!payload.wraps || typeof payload.wraps !== 'object')
      throw new Error('group-key missing wraps');
    const wrapNames = Object.keys(payload.wraps).sort();
    if (JSON.stringify(wrapNames) !== JSON.stringify([...payload.members].sort()))
      throw new Error('group-key wraps do not match member list');
    if (!payload.members.includes(ownerName))
      throw new Error('not a member of epoch ' + payload.epoch);
    if (group.approved) {
      const outside = payload.members.filter(
        (n) => !group.approved.includes(n));
      if (outside.length) {
        // Rename: the configured approved list still names the old
        // IDs, so every distribution carrying the new IDs was
        // refused and the page member table never refreshed (new-ID
        // ack/read then failed the approved-sender check, lights
        // stayed gray). A member change the owner signed (ownerAuth
        // statement matching this distribution, verified against
        // the imported owner Ed25519 key) is the authority, not the
        // stale config list; without it the refusal stands.
        const auth = payload.ownerAuth;
        const ownerEntry = members && members.get(ownerName);
        // The owner's own signed distribution (signature already
        // verified against the imported owner key above) likewise
        // outranks the stale config list, periodic rotations incl.
        let authorized = envelope.from === ownerName;
        if (auth && ownerEntry && ownerEntry.ed25519 &&
            auth.v === 1 && auth.kind === 'member-change' &&
            auth.room === payload.room && auth.epoch === payload.epoch &&
            auth.reason === payload.reason &&
            JSON.stringify([...(auth.members || [])].sort()) ===
              JSON.stringify([...payload.members].sort())) {
          try {
            await verifySignature(auth, ownerEntry.ed25519);
            authorized = true;
          } catch { authorized = false; }
        }
        if (!authorized)
          throw new Error('group-key member not in approved list: ' +
            outside[0]);
      }
    }
    if (payload.epoch <= group.currentEpoch) {
      if (group.keys.has(payload.epoch))
        return { status: 'group-key-stale', epoch: payload.epoch };
      throw new Error('stale group-key epoch ' + payload.epoch +
        ' (current ' + group.currentEpoch + ')');
    }
    const key = await unwrapGroupKey(payload.wraps[ownerName], ownerPriv);
    // No await between the final session/epoch check and installation.
    if (isCurrent && !isCurrent()) return { status: 'cancelled' };
    if (payload.epoch <= group.currentEpoch)
      return { status: 'group-key-stale', epoch: payload.epoch };
    group.keys.set(payload.epoch, key);
    noteMemberHistory(group,
      [...(group.members || []), ...payload.members]);
    group.prevMembers = [...(group.members || [])];
    group.currentEpoch = payload.epoch;
    group.members = [...payload.members].sort();
    group.approvedStale = false;
    group.closed = payload.reason === 'leave' &&
      group.members.length === 1 && group.members[0] === ownerName;
    const floor = group.currentEpoch - 2; // keep last 3 epochs, as desktop
    for (const e of [...group.keys.keys()]) if (e < floor) group.keys.delete(e);
    return { status: 'group-key', epoch: payload.epoch,
             members: group.members, reason: payload.reason };
  }
  async function decryptGroupMsg(payload, envelope, group) {
    const ackOnly = checkGroupCommon(payload, envelope, group);
    const key = group.keys.get(payload.epoch);
    if (!key) return { status: 'group-unknown-epoch', epoch: payload.epoch };
    if (b64ToBytes(payload.nonce_b64).length !== 12) throw new Error('invalid nonce length');
    if (b64ToBytes(payload.tag_b64).length !== 16) throw new Error('invalid tag length');
    const aad = enc.encode(JSON.stringify(
      ['muse-bridge-group-v1', payload.room, payload.epoch, payload.from]));
    const plain = await aesGcmDecrypt(
      key, payload.nonce_b64, payload.ciphertext_b64, payload.tag_b64, aad);
    const inner = decodeInner(dec.decode(plain));
    if (ackOnly && inner.type !== 'ack' && inner.type !== 'read')
      throw new Error('sender not an approved room member: ' + envelope.from);
    return { status: 'ok', epoch: payload.epoch,
             members: [...(group.members || [])], inner };
  }
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const uuidOrNull = (v) => (typeof v === 'string' && UUID_RE.test(v) ? v : null);
  function decodeInner(plain) {
    try {
      const d = JSON.parse(plain);
      if (d && typeof d === 'object' && typeof d.type === 'string') {
        if (d.type === 'msg') return { type: 'msg', body: String(d.body ?? '') };
        if (d.type === 'ack') return { type: 'ack', ackId: uuidOrNull(d.ack_id) };
        if (d.type === 'read') return { type: 'read', readId: uuidOrNull(d.read_id) };
        return { type: d.type, body: typeof d.body === 'string' ? d.body : plain,
                 scope: d.scope || null, ownerVisible: d.ownerVisible };
      }
    } catch { /* plain body */ }
    return { type: 'msg', body: plain };
  }
  // envelope: {from,id,ts,text}; members: Map name->{x25519,ed25519}
  async function decryptForOwner(envelope, ownerPriv, ownerName, members, group, isCurrent, resync) {
    const base = { from: envelope.from, id: envelope.id || null, ts: envelope.ts || null };
    const i = envelope.text.indexOf('payload=');
    if (i < 0) return { ...base, status: 'plaintext', inner: decodeInner(envelope.text) };
    let payload;
    try { payload = JSON.parse(envelope.text.slice(i + 8).trim()); }
    catch { return { ...base, status: 'error', error: 'malformed payload' }; }
    // Own resync request echo: ignored before the sender lookup so
    // it never renders as unknown-sender when ownerPub is absent.
    if (payload && payload.kind === 'owner-resync-req')
      return { ...base, status: 'owner-resync-ignored',
        room: payload.room || null, epoch: payload.epoch || null };
    const sender = members.get(envelope.from);
    if (!sender) return { ...base, status: 'unknown-sender' };
    try {
      await verifySignature(payload, sender.ed25519);
      if (payload.kind === 'owner-resync-resp') {
        const state = !group ? null
          : group instanceof Map ? group.get(payload.room) || null
          : group.room === payload.room ? group : null;
        if (!state) return { ...base, status: 'owner-resync-ignored',
          room: payload.room || null, epoch: payload.epoch || null };
        const r = await applyOwnerResyncResponse(payload, envelope,
          ownerPriv, ownerName, state, resync, isCurrent);
        return { ...base, ...r };
      }
      if (payload.kind === 'group-key' || payload.kind === 'group-msg') {
        // Multi-room: route by exact payload.room to that room's
        // own ring state. A room the owner did not configure is a
        // visible placeholder (pending), never a decrypt failure
        // and never decrypted with another room's key.
        const state = !group ? null
          : group instanceof Map ? group.get(payload.room) || null
          : group.room === payload.room ? group : null;
        if (!state) {
          return { ...base, status: 'group-unconfigured',
                   room: payload.room || null, epoch: payload.epoch || null };
        }
        const r = payload.kind === 'group-key'
          ? await applyGroupKey(payload, envelope, ownerPriv, ownerName, state, isCurrent, members)
          : await decryptGroupMsg(payload, envelope, state);
        return { ...base, room: payload.room, ...r };
      }
      if (payload.wraps && typeof payload.wraps === 'object') {
        const plain = await decryptMulti(payload, ownerPriv, ownerName);
        if (plain === null) {
          return { ...base, status: 'not-for-owner', recipients: Object.keys(payload.wraps) };
        }
        return { ...base, status: 'ok', recipients: Object.keys(payload.wraps),
                 inner: decodeInner(plain) };
      }
      if (payload.ephemeral_public_pem) {
        if (payload.to !== ownerName) {
          return { ...base, status: 'not-for-owner', recipients: payload.to ? [payload.to] : [] };
        }
        return { ...base, status: 'ok', recipients: [ownerName],
                 inner: decodeInner(await decryptPairwise(payload, ownerPriv)) };
      }
      return { ...base, status: 'error', error: 'malformed payload' };
    } catch (e) {
      return { ...base, status: 'error', error: e.message || String(e) };
    }
  }
  // --- owner-signed resync v1 (PROTOCOL §8.1), mirror of
  // client/owner-resync.js. On (re)connect with the owner Ed25519
  // key unlocked, the page asks members for the CURRENT epoch key
  // wrapped to the owner public key; the first valid response is
  // installed in page memory only (never persisted, private keys
  // never persisted either), later responses are ignored. No
  // response within 15s only prompts a manual rotation — the page
  // never auto-rotates an epoch.
  const RESYNC_TS_WINDOW_MS = 120 * 1000;
  const RESYNC_TIMEOUT_MS = 15 * 1000;
  // Auto-retry (owner web explicit-errors batch): a timed-out or
  // failed resync is retried automatically with a fresh signed
  // request (same verified channel, member check unchanged) up to
  // RESYNC_MAX_ATTEMPTS total attempts, so a refresh/reconnect does
  // not depend on a manual rotation when a member was briefly
  // offline. Exhaustion is reported explicitly, never silent.
  const RESYNC_MAX_ATTEMPTS = 4;
  function resyncRetryDelayMs(failedAttempt) {
    const n = Math.max(1, Math.floor(failedAttempt) || 1);
    return Math.min(30000, 5000 * Math.pow(2, Math.min(n - 1, 3)));
  }
  async function buildOwnerResyncRequest(groupState, ownerEdPriv,
      ownerName, opts) {
    const o = opts || {};
    if (!groupState || !NAME_RE.test(groupState.room || '') ||
        groupState.room === '-')
      throw new Error('owner-resync 房间名不合法');
    if (ownerName !== 'owner')
      throw new Error('owner-resync 要求 owner 名为 owner（当前为 ' +
        ownerName + '），成员端会拒绝该请求');
    if (!ownerEdPriv)
      throw new Error('缺少主人 Ed25519 私钥，无法签名 resync 请求');
    const nonce = o.nonceBytes
      ? new Uint8Array(o.nonceBytes)
      : globalThis.crypto.getRandomValues(new Uint8Array(16));
    if (nonce.length !== 16)
      throw new Error('owner-resync nonce 必须是 16 字节');
    const out = {
      v: 1, kind: 'owner-resync-req', room: groupState.room,
      epoch: groupState.currentEpoch || null, from: ownerName,
      nonce_b64: bytesToB64(nonce),
      ts: Math.floor(Number.isFinite(o.now) ? o.now : Date.now()),
    };
    const sigBuf = await subtle.sign({ name: 'Ed25519' }, ownerEdPriv,
      enc.encode(JSON.stringify(out)));
    out.sig_b64 = bytesToB64(new Uint8Array(sigBuf));
    return { wire: 'payload=' + JSON.stringify(out),
      room: out.room, epoch: out.epoch, nonce_b64: out.nonce_b64,
      ts: out.ts };
  }
  // Pending-request tracker: one outstanding nonce per room; the
  // first valid response settles it, later ones are ignored.
  function createOwnerResyncSession() {
    const pending = new Map(); // room -> {nonce_b64, epoch, ts, settled}
    return {
      begin(req) {
        pending.set(req.room, { nonce_b64: req.nonce_b64,
          epoch: req.epoch, ts: req.ts, settled: false });
      },
      pendingFor(room) { return pending.get(room) || null; },
      // True only for the first matching response.
      settle(room, nonceB64) {
        const entry = pending.get(room);
        if (!entry || entry.settled ||
            entry.nonce_b64 !== nonceB64) return false;
        entry.settled = true;
        return true;
      },
      isSettled(room) {
        const entry = pending.get(room);
        return !!(entry && entry.settled);
      },
      clear() { pending.clear(); },
    };
  }
  function checkResyncWrappedKey(w) {
    if (!w || typeof w !== 'object' || Array.isArray(w))
      throw new Error('owner-resync wrappedKey invalid');
    const keys = Object.keys(w).sort();
    const want = ['ephemeral_public_pem', 'nonce_b64', 'tag_b64',
      'wrapped_key_b64'];
    if (JSON.stringify(keys) !== JSON.stringify(want) ||
        typeof w.ephemeral_public_pem !== 'string' ||
        !w.ephemeral_public_pem)
      throw new Error('owner-resync wrappedKey invalid');
    if (b64ToBytes(w.nonce_b64).length !== 12 ||
        b64ToBytes(w.wrapped_key_b64).length !== 32 ||
        b64ToBytes(w.tag_b64).length !== 16)
      throw new Error('owner-resync wrappedKey invalid');
  }
  // Validate + install one response. Returns a decryptForOwner
  // result; 'owner-resync-ignored' for no-pending / settled /
  // stale-epoch responses (caller does not display them).
  async function applyOwnerResyncResponse(payload, envelope,
      ownerPriv, ownerName, group, resync, isCurrent) {
    const ignored = { status: 'owner-resync-ignored',
      room: payload.room || null, epoch: payload.epoch || null };
    const fields = Object.keys(payload).sort();
    const want = ['epoch', 'from', 'kind', 'nonce_b64', 'room',
      'sig_b64', 'ts', 'v', 'wrappedKey'];
    if (JSON.stringify(fields) !== JSON.stringify(want))
      throw new Error('owner-resync response fields invalid');
    if (payload.from !== envelope.from || payload.from === ownerName)
      throw new Error('owner-resync response from invalid');
    if (!Number.isInteger(payload.epoch) || payload.epoch < 1 ||
        payload.epoch > 1000000)
      throw new Error('owner-resync response epoch invalid');
    if (typeof payload.nonce_b64 !== 'string' ||
        b64ToBytes(payload.nonce_b64).length !== 16)
      throw new Error('owner-resync response nonce invalid');
    const now = resync && Number.isFinite(resync.now)
      ? resync.now : Date.now();
    if (!Number.isSafeInteger(payload.ts) ||
        Math.abs(now - payload.ts) > RESYNC_TS_WINDOW_MS)
      throw new Error('owner-resync response ts outside ±120s window');
    checkResyncWrappedKey(payload.wrappedKey);
    // Membership gate: a known member table is authoritative. With
    // no table yet, the configured approved list is only a config
    // hint and goes stale across a rename (old IDs), while the
    // responder's signature was already verified in decryptForOwner
    // against the public key the owner imported for payload.from
    // (unknown senders never reach here, bad signatures throw
    // there), and the pending-nonce + ts checks below bind the
    // response to the owner-signed request. Mirroring the #507
    // group-key handling, that verified response outranks the
    // stale list; an unsigned or unimported responder stays refused.
    if (group.members.length && !group.members.includes(payload.from))
      throw new Error('owner-resync responder not an approved member: ' +
        payload.from);
    const session = resync && resync.session;
    const pending = session && session.pendingFor(payload.room);
    if (!pending || pending.settled ||
        pending.nonce_b64 !== payload.nonce_b64) return ignored;
    // A responder behind our held epoch cannot help; keep waiting
    // for a current response instead of settling on a stale key.
    if (payload.epoch < group.currentEpoch) return ignored;
    const key = await unwrapGroupKey(payload.wrappedKey, ownerPriv);
    if (isCurrent && !isCurrent()) return { status: 'cancelled' };
    // First valid response wins; a concurrent second one that
    // unwrapped in parallel loses here and changes nothing.
    if (!session.settle(payload.room, payload.nonce_b64))
      return ignored;
    if (payload.epoch > group.currentEpoch ||
        !group.keys.has(payload.epoch)) {
      group.keys.set(payload.epoch, key);
      // A verified responder outside the configured list (and no
      // known table) proves the list stale: remember that so the
      // sender gate stops refusing new-ID messages, without
      // adopting either list as the member table.
      if (!group.members.length && group.approved &&
          group.approved.length &&
          !group.approved.includes(payload.from))
        group.approvedStale = true;
      if (payload.epoch > group.currentEpoch) {
        group.prevMembers = [...(group.members || [])];
        group.currentEpoch = payload.epoch;
        // The response carries no member table (fixed v1 fields):
        // keep the table already known; only fall back to the
        // configured approved list when no table is known yet and
        // the responder is on it. Overwriting a known (post-rename)
        // table with the stale approved old IDs made every new-ID
        // ack/read/msg fail the approved-sender check after a
        // reconnect; adopting the stale list when the responder is
        // a new ID would do the same.
        if (!group.members.length && group.approved &&
            group.approved.length && !group.approvedStale)
          group.members = [...group.approved].sort();
        noteMemberHistory(group,
          [...group.members, payload.from]);
        group.closed = false;
        const floor = group.currentEpoch - 2; // keep last 3 epochs
        for (const e of [...group.keys.keys()])
          if (e < floor) group.keys.delete(e);
      }
    }
    return { status: 'owner-resync', room: payload.room,
      epoch: payload.epoch, members: [...(group.members || [])],
      noncePrefix: payload.nonce_b64.slice(0, 8) };
  }

  // Presence (PROTOCOL §6.6): per-member HMAC topic (epoch mixed in),
  // signed retained payload verified like every other payload.
  async function presenceTopic(baseTopic, room, epoch, member) {
    // G56: '-' is the reserved no-room sentinel, never a real room.
    if (room === '-') throw new Error('room name is reserved');
    const key = await subtle.importKey('raw', enc.encode(baseTopic),
      { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const mac = await subtle.sign('HMAC', key, enc.encode(
      ['muse-bridge-presence-v1', room || '-', epoch || 0, member].join('|')));
    return 'mb-presence/' + [...new Uint8Array(mac)]
      .map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  async function verifyPresence(text, senderEd25519Pem, expectFrom, room) {
    const p = JSON.parse(text);
    if (!p || p.v !== 1 || p.kind !== 'presence') throw new Error('not presence');
    if (p.from !== expectFrom) throw new Error('presence from mismatch');
    if ((p.room || null) !== (room || null)) throw new Error('presence room mismatch');
    if (!['offline','transport-only','ready','working','blocked'].includes(p.state))
      throw new Error('invalid presence state');
    if (p.state === 'blocked' &&
        (typeof p.blockedReason !== 'string' || !p.blockedReason.trim()))
      throw new Error('blocked presence requires blockedReason');
    if (p.queuePending !== undefined && p.queuePending !== null &&
        (!Number.isInteger(p.queuePending) || p.queuePending < 0))
      throw new Error('invalid queuePending');
    if (p.peerBinding !== undefined && p.peerBinding !== null &&
        p.peerBinding !== true && p.peerBinding !== false)
      throw new Error('invalid peerBinding');
    if (p.guardianSource !== undefined && p.guardianSource !== null &&
        !['systemd-system','systemd-user','launchd','windows-service','manual','unknown']
          .includes(p.guardianSource))
      throw new Error('invalid guardianSource');
    if (p.connId !== undefined && p.connId !== null &&
        (typeof p.connId !== 'string' || !p.connId || p.connId.length > 128))
      throw new Error('invalid connId');
    await verifySignature(p, senderEd25519Pem);
    return p;
  }
  // Mirror of client/topic.js isPlaceholderTopic: reject documentation
  // placeholder topics copied verbatim (known public topic).
  function isPlaceholderTopic(topic) {
    if (typeof topic !== 'string') return false;
    if (/<[^>]*>/.test(topic)) return true;
    const raw = topic.toLowerCase().split(/[^a-z0-9]+/);
    const segments = [];
    for (let i = 0; i < raw.length; i++)
      if (raw[i]) segments.push(raw[i]);
    const joined = segments.join('-');
    if (/(^|-)replace-with(-|$)/.test(joined) ||
        /(^|-)change-me(-|$)/.test(joined) ||
        /(^|-)your(-[a-z0-9]+)*-topic(-|$)/.test(joined)) return true;
    const words = ['changeme', 'placeholder', 'example'];
    for (let i = 0; i < segments.length; i++)
      for (let j = 0; j < words.length; j++)
        if (segments[i] === words[j]) return true;
    return false;
  }
  function isPlaceholderBroker(broker) {
    if (typeof broker !== 'string') return false;
    if (/<[^>]*>/.test(broker) || /(^|[^a-z])replace-with([^a-z]|$)/i.test(broker))
      return true;
    let host;
    try { host = new URL(broker).hostname.toLowerCase(); } catch { return false; }
    while (host.length > 0 && host[host.length - 1] === '.')
      host = host.slice(0, host.length - 1);
    const domains = ['example.com', 'example.org', 'example.net'];
    for (let i = 0; i < domains.length; i++) {
      const d = domains[i];
      if (host === d) return true;
      if (host.length > d.length &&
          host.slice(host.length - d.length - 1) === '.' + d) return true;
    }
    return false;
  }
  // Plaintext ws:// is loopback-only (external review PR-B): a remote
  // ws:// broker exposes the private topic and ciphertext metadata
  // to any on-path observer and lets them inject/drop frames.
  // wss:// is allowed anywhere; ws:// only to 127.0.0.0/8, localhost
  // (incl. *.localhost, loopback per RFC 6761) or [::1]. WHATWG URL
  // parsing normalizes exotic IPv4 spellings (127.1, 0x7f000001)
  // before we see the hostname, so they cannot sneak past.
  function isLoopbackHost(hostname) {
    let host = String(hostname || '').toLowerCase();
    while (host.length > 0 && host[host.length - 1] === '.')
      host = host.slice(0, host.length - 1);
    if (host.length > 1 && host[0] === '[' && host[host.length - 1] === ']')
      host = host.slice(1, host.length - 1);
    if (host === 'localhost' ||
        (host.length > 10 && host.slice(host.length - 10) === '.localhost'))
      return true;
    if (host === '::1') return true;
    const m = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    return !!m && m.slice(1).every((o) => Number(o) <= 255);
  }
  // Returns an error string, or null when the broker URL is usable.
  function brokerUrlError(broker) {
    let url;
    try { url = new URL(String(broker || '').trim()); }
    catch { return 'broker 必须是 ws:// 或 wss:// 地址'; }
    if ((url.protocol !== 'ws:' && url.protocol !== 'wss:') || !url.hostname)
      return 'broker 必须是 ws:// 或 wss:// 地址';
    if (url.protocol === 'ws:' && url.hostname === '[::1]')
      return 'CSP 无法放行 ws://[::1]（无 IPv6 literal 写法），请改用 ws://127.0.0.1 或 ws://localhost';
    if (url.protocol === 'ws:' && !isLoopbackHost(url.hostname))
      return '明文 ws:// 只允许本机 loopback（127.0.0.1 / localhost），远程 broker 请改用 wss://';
    return null;
  }
  // Auto-reconnect backoff (external review PR-B): attempt is 1-based;
  // delay doubles 1s,2s,4s,... and is bounded at 30s. Attempts are
  // not capped (an owner-watch page should ride out a long broker
  // outage); the user stops it with the disconnect button.
  function reconnectDelayMs(attempt) {
    const n = Math.max(1, Math.floor(attempt) || 1);
    return Math.min(30000, 1000 * Math.pow(2, Math.min(n - 1, 5)));
  }
  // Parse an applicant join package pasted into the add-member
  // dialog: the public-keys JSON ({from,x25519,ed25519}), optionally
  // carrying its join fingerprint for cross-checking. Every defect
  // throws a specific error — never a silent no-op.
  function parseJoinPackage(text) {
    let d;
    try { d = JSON.parse(String(text || '').trim()); }
    catch { throw new Error('申请包不是合法 JSON，未导入、未发送任何分发'); }
    if (!d || typeof d !== 'object' || Array.isArray(d))
      throw new Error('申请包必须是 JSON 对象，未导入、未发送任何分发');
    const keys = (d.publicKeys && typeof d.publicKeys === 'object')
      ? d.publicKeys : d;
    const name = [d.from, d.name, d.member, d.id]
      .find((v) => typeof v === 'string' && v.trim());
    if (!name || !NAME_RE.test(name.trim()) || name.trim() === '-')
      throw new Error('申请包缺少合法成员 id（from 字段），未导入、未发送任何分发');
    for (const t of ['x25519', 'ed25519']) {
      if (typeof keys[t] === 'string' && /PRIVATE KEY/.test(keys[t]))
        throw new Error('申请包里是 ' + t + ' 私钥，拒绝导入（只要公钥）');
      if (typeof keys[t] !== 'string' || !keys[t].includes('PUBLIC KEY'))
        throw new Error('申请包缺少 ' + t + ' 公钥 PEM，未导入、未发送任何分发');
    }
    const fpRaw = [d.fingerprint, d.joinFingerprint, d.expectedFingerprint]
      .find((v) => typeof v === 'string' && v.trim());
    const fingerprint = fpRaw ? fpRaw.trim().toLowerCase() : null;
    if (fingerprint && !/^[0-9a-f]{64}$/.test(fingerprint))
      throw new Error('申请包指纹必须是 64 位十六进制，未导入、未发送任何分发');
    return { name: name.trim(),
      keys: { x25519: keys.x25519, ed25519: keys.ed25519 },
      fingerprint };
  }
  return { subtle, b64ToBytes, bytesToB64, pemToBytes, rawKeyBytes, importOwnerPrivate,
           importOwnerEdPrivate, encryptForRecipients, encryptGroupMessage,
           decryptForOwner, decodeInner, createGroupState, createGroupStates, parseRoomMembers,
           clearGroupStates, parseRoomList,
           memberChangeStatement, formatMemberChangeRequest,
           signMemberChange, fingerprintOf, parseJoinPackage, roomActionPlan,
           buildRoomDistribution, installLocalGroupKey,
           buildOwnerResyncRequest, createOwnerResyncSession,
           applyOwnerResyncResponse, RESYNC_TIMEOUT_MS,
           RESYNC_MAX_ATTEMPTS, resyncRetryDelayMs,
           presenceTopic, verifyPresence, isPlaceholderTopic, isPlaceholderBroker,
           isLoopbackHost, brokerUrlError, reconnectDelayMs };
})();
/* MB-CRYPTO-END */
