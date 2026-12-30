/* Owner viewer view-model (external review 4, slice 2): pure state/
   rendering logic extracted verbatim from index.html; no key handling,
   no DOM, no network. Loaded as a classic script before the inline
   app script, which consumes the MBView global. */
/* ===== owner aggregate shell view model (P0) + presence interface (P1) =====
   Single contract for desktop/phone rendering:
   {room, epoch, members:[{id, role, presence, lastSeen, queuePending,
    blockedReason}], messages:[{mid, from, ts, kind, body, decrypt,
    ackFor, ackBy, readBy}]}
   presence five states: offline / transport-only / ready / working /
   blocked. 'unknown' is only the pre-P1 placeholder before any presence
   source connects. blocked MUST carry blockedReason. Transport evidence
   (a message/ACK arriving) updates lastSeen only — it never promotes a
   member to ready/working/blocked; only the agent itself may report
   those (P1), the daemon reports transport layer only. */
/* MB-VIEWMODEL-BEGIN */
const MBView = (() => {
  const PRESENCE_STATES = ['offline', 'transport-only', 'ready', 'working', 'blocked'];
  // View-model bounds (batch 4b), mirroring server constants:
  // members=group MAX_MEMBERS, joinRequests=join MAX_RECORDS,
  // audit=audit MAX_ENTRIES. Members/joinRequests refuse new records
  // whole (zero mutation); audit is retention semantics, so it trims
  // oldest like the server instead of freezing at the first 10000.
  const MAX_VIEW_MEMBERS = 256, MAX_VIEW_JOIN_REQUESTS = 1000,
        MAX_VIEW_AUDIT = 10000, MAX_VIEW_ACKERS = 256;
  // Unverified display merge (batch E3): decrypt=failed rows merge
  // by failureCategory (never by the unauthenticated from) inside a
  // fixed 60s window anchored at the first row (<=60s merges, >60s
  // starts a new row; the window never slides). Later arrivals only
  // bump count/lastTs — their bodies are never displayed. Pending
  // placeholders (unknown-epoch/unconfigured, signed) never merge,
  // so the E1 same-mid upgrade path stays intact. Failed rows are
  // capped at 50 and evicted before verified ok/pending rows when
  // the 500-row total cap trims.
  const MAX_MESSAGES = 500, MAX_FAILED_ROWS = 50,
        MERGE_WINDOW_MS = 60000;
  // The five failed categories: plaintext-unsigned, not-for-owner,
  // unknown-sender, signature-verify-failed, decrypt-failed.
  function failureCategoryOf(ev) {
    if (ev.status === 'plaintext') return 'plaintext-unsigned';
    if (ev.status === 'not-for-owner') return 'not-for-owner';
    if (ev.status === 'unknown-sender') return 'unknown-sender';
    if (ev.status === 'group-unknown-epoch' ||
        ev.status === 'group-unconfigured' ||
        ev.status === 'ok' || ev.status === 'group-key' ||
        ev.status === 'group-key-stale' ||
        ev.status === 'owner-resync') return null;
    const errText = String(ev.error || ev.status || 'unknown');
    return /signature|验签/i.test(errText)
      ? 'signature-verify-failed' : 'decrypt-failed';
  }
  // Actionable next step per failure class (owner web explicit-
  // errors batch): a bare error string is not enough for the
  // owner to act on.
  function decryptErrorGuidance(errText) {
    const t = String(errText || '');
    if (/owner-resync/.test(t))
      return '建议：核对成员名单/成员版本与本机时钟，将自动重试补密钥，仍失败请 agent 轮换一次';
    if (/signature|验签/i.test(t))
      return '建议：核对该成员公钥是否最新（换ID后需重新导入公钥并重连），不要信任此消息';
    if (/malformed/i.test(t))
      return '建议：发送方格式错误，请让发送方升级/检查客户端，不要信任此消息';
    if (/epoch|group key|群密钥/i.test(t))
      return '建议：重连后将自动 resync 补当前 epoch，旧 epoch 请 agent 轮换后重发';
    return '建议：重连后仍失败，请让发送方确认密钥/版本，不要信任此消息';
  }
  function mergedLabel(msg) {
    return '[未验 ×' + (msg.count || 1) + '·' +
      (msg.failureCategory || 'failed') + '·' + (msg.ts || '?') +
      '–' + (msg.lastTs || msg.ts || '?') + ']';
  }
  function trimMessages(vm) {
    const dropOldestFailed = () => {
      const i = vm.messages.findIndex((m) => m.decrypt === 'failed');
      if (i < 0) return false;
      vm.messages.splice(i, 1);
      return true;
    };
    while (vm.messages.filter((m) => m.decrypt === 'failed').length >
           MAX_FAILED_ROWS)
      if (!dropOldestFailed()) break;
    while (vm.messages.length > MAX_MESSAGES)
      if (!dropOldestFailed()) vm.messages.shift();
  }
  // Three-tier owner visibility (PROTOCOL §7.1); audit retention
  // default 30 days configurable, expired pruned, metadata only.
  function visibilityLabel(scope, ownerVisible) {
    if (scope === 'group') return '群聊 · owner 可读（持有群密钥时）';
    if (scope === 'project-private') return ownerVisible
      ? '项目私聊 · ownerVisible 已开启（只对开启后的新消息生效，owner 可读；关闭后开启期间的消息仍可被 owner 解密）'
      : '项目私聊 · ownerVisible 已关闭（默认关，owner 不可读新消息；若曾开启，开启期间的旧消息仍可被 owner 解密）';
    if (scope === 'personal-private') return '个人私聊 · 永不含 owner（owner 不可读）';
    throw new Error('unknown visibility scope: ' + scope);
  }
  function pruneAudit(entries, retentionDays, now) {
    const days = retentionDays === undefined ? 30 : Number(retentionDays);
    if (!Number.isFinite(days) || days < 0)
      throw new Error('audit retention days must be >= 0');
    const cutoff = (now || Date.now()) - days * 86400000;
    const kept = entries.filter((e) => Date.parse(e.ts) >= cutoff);
    return kept.length > MAX_VIEW_AUDIT ? kept.slice(-MAX_VIEW_AUDIT) : kept;
  }
  function memberOf(id, role) {
    return { id, role: role || (id === 'owner' ? 'owner' : 'agent'),
             presence: 'unknown', suspect: false, degraded: false,
             degradedReason: null, endpoint: 'resident', health: null,
             lastSeen: null, queuePending: null,
             blockedReason: null, supervisor: null, supervisorStale: false,
             peerBinding: null, guardianSource: null };
  }
  function createViewModel(opts) {
    const o = opts || {};
    const vm = { room: o.room || (o.rooms && o.rooms[0]) || null,
                 rooms: [...(o.rooms || (o.room ? [o.room] : []))],
                 roomEpochs: {}, epoch: o.epoch || null,
                 members: [], messages: [], audit: [], joinRequests: [],
                 auditRetentionDays: o.auditRetentionDays === undefined
                   ? 30 : o.auditRetentionDays,
                 visibility: { group: true, projectPrivate: false,
                               personalPrivate: false } };
    for (const m of o.members || []) {
      const id = typeof m === 'string' ? m : m.id;
      if (id && vm.members.length < MAX_VIEW_MEMBERS &&
          !vm.members.some((x) => x.id === id))
        vm.members.push(memberOf(id, typeof m === 'string' ? null : m.role));
    }
    return vm;
  }
  function ensureMember(vm, id) {
    let m = vm.members.find((x) => x.id === id);
    if (!m) {
      m = memberOf(id);
      // Full: return a detached record so callers can write
      // lastSeen/presence harmlessly without growing stored state.
      if (vm.members.length < MAX_VIEW_MEMBERS) vm.members.push(m);
    }
    return m;
  }
  function sortMessages(vm) {
    vm.messages.sort((a, b) =>
      String(a.ts || '').localeCompare(String(b.ts || '')) ||
      String(a.mid || '').localeCompare(String(b.mid || '')));
  }
  // Serial inbound queue (batch E1): onMessage used to fire async
  // handlers concurrently, so a group-key still decrypting could
  // lose to the message needing it (unknown-epoch placeholder) and
  // ack/read could land before their target. Tasks now run one at
  // a time in arrival order. Pending (queued + running) is capped
  // by count and bytes; overflow drops the NEW arrival, keeping
  // the queued order intact, and counts the drop — the caller
  // surfaces the count, never the dropped content or id. A dropped
  // task never runs, so it triggers no ack/read association. A
  // throwing task never breaks the chain.
  const MAX_INBOUND_PENDING = 128, MAX_INBOUND_BYTES = 8 * 1024 * 1024;
  function createInboundQueue(opts) {
    const o = opts || {};
    const maxItems = o.maxItems ?? MAX_INBOUND_PENDING;
    const maxBytes = o.maxBytes ?? MAX_INBOUND_BYTES;
    let chain = Promise.resolve(), pending = 0, bytes = 0, dropped = 0;
    return {
      push(n, task) {
        const size = Math.max(0, Number(n) || 0);
        if (pending >= maxItems || bytes + size > maxBytes) {
          dropped++;
          if (o.onDrop) try { o.onDrop(dropped); } catch {}
          return false;
        }
        pending++; bytes += size;
        chain = chain.then(task).catch((e) => {
          // Never swallow silently: the caller surfaces the failure
          // (a throwing task still never breaks the chain).
          if (o.onError) try { o.onError(e); } catch {}
        }).finally(() => {
          pending--; bytes -= size;
        });
        return true;
      },
      snapshot() { return { pending, bytes, dropped }; },
      idle() { return chain; },
    };
  }
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  // Message-id comparison key: UUIDs compare lowercase (a
  // case-flipped replay is the same message, matching the dedup
  // gate); other ids compare exactly.
  function midKey(mid) {
    return typeof mid === 'string' && UUID_RE.test(mid)
      ? mid.toLowerCase() : mid;
  }
  // event: decryptForOwner result {from,id,ts,status,inner,epoch,members,
  // error,recipients}. Returns the stored message, or null for duplicates.
  function ingest(vm, ev) {
    if (!ev || !ev.from) return null;
    const mid = ev.id || null;
    // Same-mid handling: a verified (decrypt ok) row is never
    // overwritten. A placeholder row (unknown-epoch/unconfigured/
    // failed) is upgraded in place when the same sender's event
    // later verifies ok — key arrived, redelivery decrypts — so
    // the plaintext is not permanently lost behind the placeholder;
    // ackBy/readBy gathered meanwhile are preserved at the tail.
    let upgrade = null;
    if (mid) {
      const existing = vm.messages.find(
        (m) => m.mid && midKey(m.mid) === midKey(mid));
      if (existing) {
        // Only a verified ok *message* upgrades, and only a
        // placeholder: other ok kinds (ack/join/visibility) with
        // the same mid are refused whole, zero side effects. A
        // verified placeholder (unknown-epoch/unconfigured, signed
        // before the key check) keeps its sender gate; an
        // unverified placeholder's from is unauthenticated, so it
        // must not squat the mid against the real sender.
        const verifiedPlaceholder = existing.decrypt === 'pending';
        if (existing.decrypt !== 'ok' && ev.status === 'ok' &&
            ev.inner && ev.inner.type === 'msg' &&
            (!verifiedPlaceholder || existing.from === ev.from) &&
            !(existing.count > 1))
          upgrade = existing;
        else if (existing.count > 1 && ev.status === 'ok' &&
                 ev.inner && ev.inner.type === 'msg') {
          // A merged row (count>1) is never upgraded whole: the
          // verified message starts its own row and the merged
          // unverified count stays visible beside it.
        } else return null;
      }
    }
    // E3 merge, before ensureMember: a merged arrival must not
    // register its unauthenticated from or touch lastSeen, trigger
    // ack/read association, or enter audit. The row's ts stays
    // frozen at the first arrival; lastTs tracks the latest.
    const failCat = failureCategoryOf(ev);
    if (failCat && !upgrade) {
      const evMs = Date.parse(ev.ts || '');
      if (Number.isFinite(evMs)) {
        for (let i = vm.messages.length - 1; i >= 0; i--) {
          const row = vm.messages[i];
          if (row.decrypt !== 'failed' ||
              row.failureCategory !== failCat) continue;
          const firstMs = Date.parse(row.ts || '');
          if (!Number.isFinite(firstMs)) continue;
          const delta = evMs - firstMs;
          if (delta >= 0 && delta <= MERGE_WINDOW_MS) {
            row.count = (row.count || 1) + 1;
            if (!row.lastTs || evMs > Date.parse(row.lastTs))
              row.lastTs = ev.ts;
            return row;
          }
        }
      }
    }
    // Failed rows never register a member: their from is
    // unauthenticated (or, for not-for-owner, not a message to us),
    // so it must not pollute the member list or lastSeen.
    if (!failCat) {
      const member = ensureMember(vm, ev.from);
      if (ev.ts) member.lastSeen = ev.ts; // transport evidence only
    }
    // Expected recipients for the per-person delivery lights:
    // explicit ev.expected (own sends), else multi/pairwise
    // recipients, else the room member snapshot on a group msg.
    // Bounded, deduped, sender excluded.
    const expectedSrc = Array.isArray(ev.expected) ? ev.expected
      : Array.isArray(ev.recipients) ? ev.recipients
      : (ev.room && Array.isArray(ev.members)) ? ev.members : [];
    const expected = [...new Set(expectedSrc
      .filter((n) => typeof n === 'string' && n && n !== ev.from))]
      .slice(0, MAX_VIEW_ACKERS);
    const base = { mid, from: ev.from, ts: ev.ts || null, kind: 'msg',
                   room: ev.room || null, epoch: ev.epoch ?? null,
                   body: '', decrypt: 'ok', ackFor: null, ackBy: [], readBy: [],
                   expected,
                   failureCategory: null, count: 1,
                   lastTs: ev.ts || null };
    let msg;
    if (ev.status === 'ok' && ev.inner && ev.inner.type === 'ack') {
      msg = { ...base, kind: 'ack', ackFor: ev.inner.ackId || null,
              body: 'ack 已确认' };
      // ack/read never attach to a failed (merged) row: skip it so a
      // same-mid verified row later in the list still gets them.
      const target = vm.messages.find((m) => m.mid && m.decrypt !== 'failed' &&
        (m.room || null) === (msg.room || null) &&
        midKey(m.mid) === midKey(msg.ackFor));
      if (target && target.from !== ev.from &&
          target.ackBy.length < MAX_VIEW_ACKERS &&
          !target.ackBy.includes(ev.from)) target.ackBy.push(ev.from);
    } else if (ev.status === 'ok' && ev.inner && ev.inner.type === 'read') {
      msg = { ...base, kind: 'read', ackFor: ev.inner.readId || null,
              body: 'read 已读' };
      // ack/read never attach to a failed (merged) row: skip it so a
      // same-mid verified row later in the list still gets them.
      const target = vm.messages.find((m) => m.mid && m.decrypt !== 'failed' &&
        (m.room || null) === (msg.room || null) &&
        midKey(m.mid) === midKey(msg.ackFor));
      if (target && target.from !== ev.from &&
          target.readBy.length < MAX_VIEW_ACKERS &&
          !target.readBy.includes(ev.from)) target.readBy.push(ev.from);
    } else if (ev.status === 'group-key' || ev.status === 'group-key-stale' ||
               ev.status === 'owner-resync') {
      if (ev.epoch) { vm.epoch = ev.epoch;
        if (ev.room) vm.roomEpochs[ev.room] = ev.epoch; }
      for (const id of ev.members || []) ensureMember(vm, id);
      if (ev.status === 'owner-resync')
        vm.audit = pruneAudit([...vm.audit,
          { ts: ev.ts || new Date().toISOString(),
            type: 'owner-resync', result: 'responded',
            room: ev.room || null, epoch: ev.epoch ?? null,
            noncePrefix: ev.noncePrefix || null, from: ev.from }],
          vm.auditRetentionDays);
      msg = { ...base, kind: 'system',
              body: '房间 ' + (ev.room || '?') + ' 群密钥 epoch ' +
                (ev.epoch ?? '?') +
                (ev.status === 'group-key' ? ' 已应用'
                  : ev.status === 'owner-resync'
                    ? ' 已通过 owner resync 补齐（当前 epoch，只存内存）'
                    : ' 已持有') +
                (ev.members && ev.members.length
                  ? '，成员 ' + ev.members.join(',') : '') };
    } else if (ev.status === 'ok' && ev.inner &&
               (ev.inner.type === 'join-request' ||
                ev.inner.type === 'join-decision')) {
      // Dual-track joining in the shell: invite/apply entrances share
      // ONE approval record (client/join.js); the shell only mirrors
      // it — pending first, owner decision final, never two states.
      const jr = ev.inner.request || {};
      let rec = vm.joinRequests.find((r) => r.id === jr.id);
      if (!rec && jr.id && vm.joinRequests.length < MAX_VIEW_JOIN_REQUESTS) {
        rec = { ...jr, tracks: [...(jr.tracks || [])] };
        vm.joinRequests.push(rec);
      }
      // Full: rec stays null; the system message below still shows
      // who applied, but no record is stored (zero mutation).
      // Mirror merge: a later request for the same record syncs the
      // fields that can still move — tracks (union, both entrances),
      // a real fingerprint-check result (mismatch/match; 'unchecked'
      // never downgrades a recorded result, same as join.js),
      // inviter and per-track expiry — and fills identity fields a
      // decision-first record may lack. It never rewrites status or
      // the decision fields: once final, a request snapshot that
      // still says 'pending' must not resurrect the record.
      if (rec) {
        for (const f of ['candidateId', 'room', 'fingerprint'])
          if (!rec[f] && jr[f]) rec[f] = jr[f];
        const incomingTracks = jr.tracks ||
          (jr.track ? [jr.track === 'self' ? 'apply' : jr.track] : []);
        if (!Array.isArray(rec.tracks)) rec.tracks = [];
        for (const t of incomingTracks)
          if (t && !rec.tracks.includes(t)) rec.tracks.push(t);
        let check = jr.fingerprintCheck || null;
        if (!check && jr.expectedFingerprint && rec.fingerprint)
          check = { result: String(jr.expectedFingerprint).toLowerCase() ===
                      String(rec.fingerprint).toLowerCase()
                      ? 'match' : 'mismatch',
                    expectedFingerprint: jr.expectedFingerprint };
        if (check && ['match', 'mismatch'].includes(check.result))
          rec.fingerprintCheck = { ...check };
        else if (check && check.result === 'unchecked' &&
                 !rec.fingerprintCheck)
          rec.fingerprintCheck = { ...check };
        if (jr.invitedBy && !rec.invitedBy) rec.invitedBy = jr.invitedBy;
        if (jr.trackExpiresAt)
          rec.trackExpiresAt = { ...(rec.trackExpiresAt || {}),
                                 ...jr.trackExpiresAt };
        if (jr.expiresAt !== undefined) rec.expiresAt = jr.expiresAt;
        // Audit: owner override of a mismatch must never be a
        // silent pass in the shell. Merge it from a later request
        // snapshot or the decision payload itself; a snapshot
        // without it (null/absent) never erases a recorded one.
        const ov = jr.fingerprintCheckOverride ||
          ev.inner.fingerprintCheckOverride || null;
        if (ov && typeof ov === 'object' && ov.reason)
          rec.fingerprintCheckOverride = { ...ov };
        if (jr.fingerprintCheckAtDecision && !rec.fingerprintCheckAtDecision)
          rec.fingerprintCheckAtDecision = jr.fingerprintCheckAtDecision;
        if (!rec.status && ev.inner.type === 'join-request')
          rec.status = 'pending';
      }
      // Only the owner's signed decision counts. A non-owner
      // join-decision is mirrored as an ignored system event and
      // never changes the record (join.js decide() enforces the
      // same rule on the writing side). Final-state guard: an
      // approved/rejected (or joined, which already passed
      // approval) record can never flip — a later contrary owner
      // decision is mirrored as ignored, a repeat of the same
      // decision is an idempotent no-op keeping decidedAt.
      const ownerDecision = ev.inner.type === 'join-decision' &&
        ev.from === 'owner' &&
        ['approved', 'rejected'].includes(ev.inner.decision);
      const finalStatus = rec &&
        ['approved', 'rejected', 'joined'].includes(rec.status)
        ? rec.status : null;
      const decisionFlip = !!(ownerDecision && finalStatus &&
        ev.inner.decision !== finalStatus &&
        !(finalStatus === 'joined' && ev.inner.decision === 'approved'));
      if (rec && ownerDecision && !finalStatus) {
        rec.status = ev.inner.decision; rec.decidedBy = ev.from;
        rec.decidedAt = ev.ts || null;
        // A rehearsal decision must never look like production in
        // the owner view (signed context, client/register.js).
        rec.decisionContext = ev.inner.context ||
          jr.decisionContext || 'production';
      }
      const tracks = rec && rec.tracks && rec.tracks.length
        ? rec.tracks.join('+') : '?';
      const who = (rec && rec.candidateId) || jr.candidateId || jr.id || '?';
      msg = { ...base, kind: 'system',
              body: ev.inner.type === 'join-request'
                ? (finalStatus
                    ? '新人加入' +
                      (finalStatus === 'approved' ? '已批准' :
                       finalStatus === 'joined' ? '已加入' : '已拒绝') +
                      '（后续 request 已合并，终局不变）: '
                    : '新人加入待审批: ') + who +
                  '（' + tracks + '，指纹 ' +
                  String((rec && rec.fingerprint) ||
                         jr.fingerprint || '').slice(0, 12) + '…' +
                  (rec && rec.fingerprintCheck &&
                   rec.fingerprintCheck.result === 'mismatch'
                    ? '，指纹核对✗不一致' : '') + '）'
                : decisionFlip
                  ? '新人加入决定已忽略（终局已定: ' + finalStatus +
                    '，不可翻案）: ' + who
                  : ownerDecision
                    ? '新人加入已' +
                      (ev.inner.decision === 'approved' ? '批准' : '拒绝') +
                      ((ev.inner.context || jr.decisionContext) ===
                        'rehearsal' ? '（演练，非正式批准）' : '') +
                      ': ' + who
                    : '新人加入决定已忽略（非 owner: ' + ev.from + '）: ' +
                      who };
    } else if (ev.status === 'ok' && ev.inner &&
               ev.inner.type === 'visibility-change') {
      if (ev.inner.scope === 'project-private')
        vm.visibility.projectPrivate = !!ev.inner.ownerVisible;
      vm.audit = pruneAudit([...vm.audit,
        { ts: ev.ts || new Date().toISOString(), type: 'visibility-change',
          actor: ev.from, scope: ev.inner.scope,
          ownerVisible: !!ev.inner.ownerVisible }],
        vm.auditRetentionDays);
      msg = { ...base, kind: 'system', eventType: 'visibility-change',
              body: '可见性变更：' + ev.from + ' 于 ' +
                (ev.inner.ts || ev.ts || '') + ' ' +
                (ev.inner.ownerVisible ? '开启' : '关闭') +
                ' project-private ownerVisible（仅元数据，无正文）｜' +
                visibilityLabel(ev.inner.scope, ev.inner.ownerVisible) };
    } else if (ev.status === 'ok') {
      if (ev.room && ev.epoch) vm.roomEpochs[ev.room] = ev.epoch;
      if (ev.inner && ev.inner.type === 'msg')
        vm.audit = pruneAudit([...vm.audit,
          { ts: ev.ts || new Date().toISOString(), type: 'owner-view',
            actor: 'owner', from: ev.from, mid }],
          vm.auditRetentionDays);
      msg = { ...base, body: (ev.inner && ev.inner.body) || '' };
    } else if (ev.status === 'plaintext') {
      msg = { ...base, decrypt: 'failed', failureCategory: 'plaintext-unsigned',
              body: '[未加密、未验签] ' + ((ev.inner && ev.inner.body) || '') };
    } else if (ev.status === 'group-unknown-epoch' || ev.status === 'group-unconfigured') {
      // Visible, never silently dropped: owner must see a message exists.
      msg = { ...base, decrypt: 'pending',
              failureCategory: ev.status === 'group-unknown-epoch'
                ? 'unknown-epoch' : 'group-unconfigured',
              body: ev.status === 'group-unknown-epoch'
                ? '[房间 ' + (ev.room || '?') + ' 群消息 epoch ' +
                  (ev.epoch ?? '?') + ' 无密钥，错过分发；重连 resync 只补当前 epoch，旧 epoch 请 agent 轮换后重发]'
                : '[房间 ' + (ev.room || '?') +
                  ' 未配置，填入房间名单后重连可解明文]' };
    } else if (ev.status === 'not-for-owner') {
      msg = { ...base, kind: 'system', decrypt: 'failed',
              failureCategory: 'not-for-owner',
              body: '加密给 ' + ((ev.recipients || []).join(', ') || '他人') + '，主人不可读' };
    } else if (ev.status === 'unknown-sender') {
      msg = { ...base, decrypt: 'failed', failureCategory: 'unknown-sender',
              body: '[未知发送者：没有其公钥，未解密]' };
    } else {
      const errText = String(ev.error || ev.status || 'unknown');
      msg = { ...base, decrypt: 'failed',
              failureCategory: /signature|验签/i.test(errText)
                ? 'signature-verify-failed' : 'decrypt-failed',
              body: '[解密/验签失败：' + errText + '；' +
                decryptErrorGuidance(errText) + ']' };
    }
    if (upgrade) {
      const ackBy = upgrade.ackBy, readBy = upgrade.readBy;
      const expected = msg.expected && msg.expected.length
        ? msg.expected : (upgrade.expected || []);
      Object.assign(upgrade, msg, { ackBy, readBy, expected });
      msg = upgrade;
    } else {
      vm.messages.push(msg);
      trimMessages(vm);
    }
    // ack/read that arrived before their target (or while it was
    // a placeholder) backfill onto it now that it exists/upgraded.
    if (msg.mid && msg.kind === 'msg' && msg.decrypt !== 'failed') {
      for (const m of vm.messages) {
        if (!m.ackFor || (m.room || null) !== (msg.room || null) ||
            midKey(m.ackFor) !== midKey(msg.mid)) continue;
        const list = m.kind === 'ack' ? msg.ackBy
          : m.kind === 'read' ? msg.readBy : null;
        if (list && m.from !== msg.from &&
            list.length < MAX_VIEW_ACKERS &&
            !list.includes(m.from)) list.push(m.from);
      }
    }
    sortMessages(vm);
    return msg;
  }
  function setPresence(vm, id, presence, opts) {
    if (presence !== 'unknown' && !PRESENCE_STATES.includes(presence))
      throw new Error('invalid presence: ' + presence);
    const o = opts || {};
    if (presence === 'blocked' && !o.blockedReason)
      throw new Error('blocked presence requires blockedReason');
    const m = ensureMember(vm, id);
    m.presence = presence;
    if (o.room) {
      if (!m.presenceByRoom) m.presenceByRoom = {};
      m.presenceByRoom[o.room] = { presence, suspect: !!o.suspect,
        lastSeen: o.lastSeen || null };
    }
    m.blockedReason = presence === 'blocked' ? String(o.blockedReason) : null;
    m.suspect = !!o.suspect;
    if (o.degraded !== undefined) m.degraded = !!o.degraded;
    if (o.degradedReason !== undefined) m.degradedReason = o.degradedReason;
    if (o.endpoint !== undefined) m.endpoint = o.endpoint;
    if (o.health !== undefined) m.health = o.health;
    if (o.lastSeen !== undefined) m.lastSeen = o.lastSeen;
    if (o.queuePending !== undefined) m.queuePending = o.queuePending;
    if (o.supervisor !== undefined) m.supervisor = o.supervisor;
    if (o.supervisorStale !== undefined) m.supervisorStale = !!o.supervisorStale;
    if (o.supervisorClockSkew !== undefined) m.supervisorClockSkew = !!o.supervisorClockSkew;
    if (o.guardianSource !== undefined)
      m.guardianSource = o.guardianSource || null;
    if (o.peerBinding !== undefined) {
      if (o.peerBinding !== null && o.peerBinding !== true &&
          o.peerBinding !== false)
        throw new Error('invalid peerBinding');
      m.peerBinding = o.peerBinding;
    }
    return m;
  }
  function snapshot(vm) {
    return JSON.parse(JSON.stringify({
      room: vm.room, rooms: vm.rooms, roomEpochs: vm.roomEpochs,
      epoch: vm.epoch, visibility: vm.visibility,
      auditRetentionDays: vm.auditRetentionDays, audit: vm.audit,
      members: vm.members, messages: vm.messages,
      joinRequests: vm.joinRequests,
      pendingJoinCount: pendingJoins(vm).length,
      aggregate: aggregate(vm) }));
  }
  // Presence tracker: signed records only (caller verifies);
  // bootId+seq monotonic, LWT suspect-only (never offline, old LWT
  // never overwrites newer heartbeat), agent TTL fallback, 90s
  // suspect / 180s offline (resident) or degraded/unknown (mobile).
  function createPresenceTracker(opts) {
    // Fixed 90s/180s (batch F2): the owner web tracker does not
    // take suspect/offline overrides — client-side slow-heartbeat
    // caps (450s/900s) must not stretch the owner's view.
    const suspectMs = 90000, offlineMs = 180000;
    const records = new Map();
    function apply(p, now) {
      now = now || Date.now();
      const key = p.from + '|' + (p.room || '');
      const prev = records.get(key), ts = Date.parse(p.ts);
      if (!Number.isFinite(ts)) return false;
      if (p.lwt) {
        // LWT only marks suspect/degraded, never offline. The will is
        // signed at connect time (ts older than that connection's
        // heartbeats by construction), so freshness is connId, not
        // ts: only the LWT of the connection last seen alive (same
        // boot + connId) counts; an old connection's LWT after a
        // reconnect heartbeat is rejected. Legacy no-connId pairs
        // keep the old ts rule. (Mirrors client/presence.js.)
        if (prev && prev.bootId !== p.bootId) return false;
        if (prev && (prev.connId || p.connId)) {
          if (!prev.connId || !p.connId || prev.connId !== p.connId)
            return false;
        } else if (prev && ts < prev.ts) return false;
        if (prev && prev.lwtAt && ts <= prev.lwtAt) return false;
        if (prev && (p.epoch || 0) < (prev.epoch || 0)) return false;
        records.set(key, { ...prev, from: p.from, room: p.room || null, bootId: p.bootId,
          connId: prev ? prev.connId || null : p.connId || null,
          seq: prev ? prev.seq : 0,
          state: prev ? prev.state : 'unknown',
          ts: prev ? prev.ts : ts,
          lastSeen: prev ? prev.lastSeen : ts, epoch: p.epoch || 0,
          ttlMs: prev ? prev.ttlMs || 0 : 0,
          blockedReason: prev ? prev.blockedReason : null,
          queuePending: prev ? prev.queuePending : null,
          supervisor: prev ? prev.supervisor || null : null,
          peerBinding: prev ? (prev.peerBinding ?? null) : null,
          guardianSource: prev ? (prev.guardianSource ?? null)
            : (p.guardianSource ?? null),
          endpoint: prev ? prev.endpoint : (p.endpoint || 'resident'),
          health: prev ? prev.health || null : null,
          lwtAt: ts });
        return true;
      }
      if (prev && prev.bootId === p.bootId && p.seq <= prev.seq &&
          !(prev.lwtAt && ts > prev.ts)) return false;
      if (prev && prev.bootId === p.bootId && ts < prev.ts) return false;
      if (prev && prev.bootId !== p.bootId && ts <= prev.ts) return false;
      if (prev && (p.epoch || 0) < (prev.epoch || 0)) return false;
      records.set(key, { from: p.from, room: p.room || null, bootId: p.bootId,
        connId: p.connId || null, seq: p.seq,
        state: p.state, ts, lastSeen: ts, epoch: p.epoch || 0,
        ttlMs: p.ttlMs || 0,
        blockedReason: p.state === 'blocked' ? p.blockedReason : null,
        queuePending: p.queuePending ?? null,
        supervisor: p.supervisor || null,
        peerBinding: p.peerBinding ?? null,
        guardianSource: p.guardianSource ?? null,
        endpoint: p.endpoint || 'resident',
        health: p.health || null, lwtAt: null });
      return true;
    }
    function evaluate(member, now, room) {
      now = now || Date.now();
      const r = records.get(member + '|' + (room || ''));
      if (!r) return { id: member, presence: 'unknown', suspect: false,
        degraded: false, degradedReason: null, endpoint: 'resident',
        health: null, lastSeen: null, queuePending: null, blockedReason: null,
        supervisor: null, supervisorStale: false, supervisorClockSkew: false,
        peerBinding: null, guardianSource: null };
      const age = now - r.lastSeen;
      const endpoint = r.endpoint || 'resident';
      let presence = r.state, suspect = false;
      let degraded = false, degradedReason = null;
      if (r.state === 'unknown') { suspect = true; degraded = true;
        degradedReason = 'lwt-received'; }
      else if (r.state !== 'offline') {
        if (age > offlineMs) {
          if (endpoint === 'mobile') {
            presence = 'unknown'; suspect = true;
            degraded = true; degradedReason = 'mobile-timeout';
          } else presence = 'offline';
        } else if (age > suspectMs) suspect = true;
        else if (['ready','working','blocked'].includes(r.state) &&
                 r.ttlMs > 0 && now - r.ts > r.ttlMs)
          presence = 'transport-only';
        if (r.lwtAt && presence !== 'offline') {
          suspect = true; degraded = true;
          degradedReason = degradedReason || 'lwt-received';
        }
      }
      const sup = r.supervisor || null;
      if (sup && sup.degraded && presence !== 'offline') {
        degraded = true;
        degradedReason = sup.degradedReason || degradedReason || 'supervisor-degraded';
      }
      if (r.health && r.health.degradedReason && presence !== 'offline' &&
          !degraded) { degraded = true; degradedReason = r.health.degradedReason; }
      // Stale judged ONLY by supervisor updatedAt (15s rewrite, stale
      // past 45s). Degraded is the main state, stale secondary;
      // intentional stop distinct, never accidental-stale.
      const updated = sup && sup.updatedAt ? Date.parse(sup.updatedAt) : NaN;
      // Clamped like client/presence.js: this shell never runs the
      // client normalize, so integer-check + clamp here too — an
      // absurd heartbeatMs must not mask staleness.
      const supHeartbeatMs = sup && Number.isInteger(sup.heartbeatMs) &&
        sup.heartbeatMs > 0
        ? Math.min(60000, Math.max(1000, sup.heartbeatMs)) : 15000;
      const staleMs = 3 * supHeartbeatMs;
      // Future updatedAt beyond 5s clock tolerance = stale/clock
      // anomaly, never fresh (same rule as client/presence.js).
      const clockSkew = Number.isFinite(updated) && updated - now > 5000;
      return { id: member, presence, suspect, degraded, degradedReason,
        endpoint, health: r.health || null,
        lastSeen: new Date(r.lastSeen).toISOString(),
        queuePending: presence === 'offline' ? null : r.queuePending,
        blockedReason: presence === 'blocked' ? r.blockedReason : null,
        supervisor: sup,
        supervisorClockSkew: clockSkew,
        supervisorStale: !!sup && sup.supervised && !sup.intentionalStop &&
          (clockSkew || !(now - updated <= staleMs)),
        peerBinding: r.peerBinding ?? null,
        guardianSource: r.guardianSource ?? null };
    }
    return { apply, evaluate };
  }
  // One-glance presence text: state + suspect + blocked reason +
  // queue, so desktop/phone chips read identically.
  const PRESENCE_LABEL = { unknown: '状态未知', offline: '离线',
    'transport-only': '仅传输在线', ready: '就绪', working: '处理中',
    blocked: '阻塞' };
  function presenceLabel(member) {
    if (!member) return '';
    let text = member.suspect ? '疑似离线'
      : (PRESENCE_LABEL[member.presence] || member.presence);
    if (member.presence === 'blocked' && member.blockedReason)
      text += '（' + member.blockedReason + '）';
    if (member.degraded)
      text += ' · degraded' + (member.degradedReason
        ? '（' + member.degradedReason + '）' : '');
    if (member.queuePending) text += ' · 队列 ' + member.queuePending;
    // Cumulative disconnects only; totalOutageMs stays in chip title.
    if (member.health && member.health.disconnectCount)
      text += ' · 断连 ' + member.health.disconnectCount;
    // Per-room presence: a fresh room must not mask another room
    // being offline, so each room's state is named on the chip.
    const byRoom = member.presenceByRoom &&
      Object.entries(member.presenceByRoom);
    if (byRoom && byRoom.length > 1)
      text += ' · 分房 ' + byRoom.sort().map(([room, r]) =>
        room + ':' + (r.suspect ? '疑似离线'
          : (PRESENCE_LABEL[r.presence] || r.presence))).join(' / ');
    return text;
  }
  // Peer-binding tri-state text (daemon lastPeerBinding via signed
  // presence): null = no verified peer payload yet this boot
  // (unknown, not red), true = binding normal, false = downgrade.
  function bindingLabel(member) {
    const b = member ? member.peerBinding : null;
    return b === true ? '绑定正常'
      : b === false ? '绑定降级告警' : '绑定待首条消息';
  }
  // One-glance join record text; mismatch override reason is
  // always shown so an owner override is never a silent pass.
  function joinLabel(r) {
    const check = r.fingerprintCheck && r.fingerprintCheck.result;
    const ov = r.fingerprintCheckOverride;
    return (r.status === 'pending' ? '待审批' :
      r.status === 'approved' ? '已批准' :
      r.status === 'joined' ? '已加入' : '已拒绝') +
      (r.decisionContext === 'rehearsal' ? '（演练）' : '') + ' · ' +
      r.candidateId + '（' + (r.tracks || []).join('+') +
      (r.invitedBy ? '，邀请人 ' + r.invitedBy : '') + '，指纹 ' +
      String(r.fingerprint || '').slice(0, 12) + '…' +
      (check === 'match' ? '，指纹核对✓' :
       check === 'mismatch' ? '，指纹核对✗不一致' +
         (ov ? '（owner已覆盖批准：' + String(ov.reason || '') + '）' : '') :
       check === 'unchecked' ? '，指纹未核对' : '') + '）';
  }
  function pendingJoins(vm) {
    return vm.joinRequests.filter((r) => r.status === 'pending');
  }
  // One-glance supervisor text. Degraded (crash-loop slow-retry,
  // never gives up) is the main state and stays visible with its
  // reason; gaveUp is legacy from pre-guardian supervisors.
  function supervisorLabel(member) {
    const sup = member && member.supervisor;
    if (!sup) return '';
    if (!sup.supervised) return '无保活';
    const exit = sup.lastExit
      ? ' · 最近退出 ' + (sup.lastExit.signal ||
          ('code ' + (sup.lastExit.code ?? '?'))) +
        (sup.lastExit.at ? ' ' + sup.lastExit.at : '') : '';
    const counts = '连续重启 ' + (sup.consecutiveRestarts ?? '?') +
      ' · 累计 ' + (sup.totalRestarts ?? '?');
    let text = sup.degraded
      ? '保活 degraded 慢重试（永不放弃）' +
        (sup.degradedReason ? '：' + sup.degradedReason : '') +
        ' · ' + counts + exit
      : sup.gaveUp
      ? '保活已放弃（旧版达重启上限）· ' + counts + exit
      : sup.intentionalStop
        ? '已主动停止（' + (sup.stopReason || 'intentional') + '）· ' + counts + exit
        : '保活中 · ' + counts + exit;
    if (sup.updatedAt) text += ' · 状态更新于 ' + sup.updatedAt;
    if (member.supervisorClockSkew && !sup.intentionalStop)
      text += '（时钟异常：supervisor 状态时间在未来）';
    else if (member.supervisorStale && !sup.intentionalStop)
      text += '（stale：supervisor 状态超过 ' +
        Math.round(3 * (Number.isInteger(sup.heartbeatMs) &&
          sup.heartbeatMs > 0
          ? Math.min(60000, Math.max(1000, sup.heartbeatMs)) : 15000) / 1000) +
        's 未更新）';
    return text;
  }
  // Top aggregate bar: PURE derivation from the view model (no
  // protocol change, no stored secrets) so the owner sees blockers
  // and to-dos at a glance. Agents only — the owner has no presence
  // heartbeat and must not pollute the counts. Buckets partition
  // agents: suspect wins over every presence (a suspect member is
  // NEVER counted online), then offline, then online
  // (transport-only/ready/working/blocked), else unknown. Queue
  // sums only known numbers and reports how many are unknown, so
  // "0" is never faked from missing data. Unacked/unread count a
  // msg until every expected agent (all agents except the sender)
  // has acked/read it — partial arrival still counts as not done.
  const MESSAGE_KINDS = ['msg', 'ack', 'read', 'system'];
  // Guardian source is reported ONLY as measured on that machine
  // (explicit guardianSource field); never inferred from
  // supervisor.supervised — a supervised daemon may sit under any
  // external guard, or none that we have verified.
  const GUARDIAN_SOURCES = ['systemd-system', 'systemd-user', 'launchd',
    'windows-service', 'manual', 'unknown'];
  function guardianSourceOf(member) {
    const raw = member && member.guardianSource;
    if (raw === 'unknown') return '未知（显式上报）';
    if (raw === 'manual') return 'manual（无 OS 守护）';
    return GUARDIAN_SOURCES.includes(raw) ? raw : '未知（未实测上报）';
  }
  // Data freshness for one member row: every aggregate row carries
  // its data time; stale (older than the 90s presence suspect
  // threshold) or future-dated data never counts as online.
  function memberFreshness(member, now, suspectMs) {
    const t = member && member.lastSeen ? Date.parse(member.lastSeen) : NaN;
    if (!Number.isFinite(t)) return { freshness: 'unknown', ageMs: null };
    const ageMs = now - t;
    if (ageMs < -5000) return { freshness: 'clock-skew', ageMs };
    return { freshness: ageMs <= suspectMs ? 'fresh' : 'stale', ageMs };
  }
  function supervisorAnomalyKinds(member) {
    const sup = member && member.supervisor;
    if (!sup) return []; // unknown is not an anomaly, and not "fine"
    const kinds = [];
    if (!sup.supervised) kinds.push('no-guard');
    if (sup.degraded) kinds.push('degraded');
    if (sup.gaveUp) kinds.push('gave-up');
    if (sup.supervised && !sup.intentionalStop && member.supervisorStale)
      kinds.push('stale');
    if (!sup.intentionalStop && member.supervisorClockSkew)
      kinds.push('clock-skew');
    return kinds;
  }
  function aggregate(vm, opts) {
    const o = opts || {};
    const now = o.now === undefined ? Date.now() : o.now;
    const suspectMs = o.suspectMs || 90000;
    // Join candidates are mirrored into members by ingest, but a
    // pending/rejected candidate is not a member yet: exclude them
    // from counts and from expected ack/read recipients.
    const candidates = new Set(vm.joinRequests
      .filter((r) => r.status === 'pending' || r.status === 'rejected')
      .map((r) => r.candidateId));
    const agents = vm.members.filter(
      (m) => m.role !== 'owner' && !candidates.has(m.id));
    const agg = { agentCount: agents.length, online: 0, suspect: 0,
      offline: 0, unknown: 0, queueTotal: 0, queueUnknown: 0,
      blocked: [], degraded: [], supervisorAnomalies: [],
      supervisorUnknown: 0, pendingJoinCount: pendingJoins(vm).length,
      messageCount: 0, unackedCount: 0, unreadCount: 0,
      undecryptableCount: 0, members: [], latestConclusion: null,
      generatedAt: new Date(now).toISOString() };
    for (const m of agents) {
      const { freshness, ageMs } = memberFreshness(m, now, suspectMs);
      const stale = freshness === 'stale' || freshness === 'clock-skew';
      let effective = m.presence;
      if (m.suspect || (stale && m.presence !== 'offline'))
        effective = 'suspect';
      else if (freshness === 'unknown' &&
               PRESENCE_STATES.includes(m.presence) &&
               m.presence !== 'offline')
        effective = 'unknown'; // no data time: cannot claim online
      agg.members.push({ id: m.id, presence: m.presence, effective,
        dataAt: m.lastSeen || null, freshness, ageMs,
        queuePending: m.queuePending ?? null,
        guardianSource: guardianSourceOf(m) });
      if (effective === 'suspect') agg.suspect++;
      else if (effective === 'offline') agg.offline++;
      else if (PRESENCE_STATES.includes(effective)) agg.online++;
      else agg.unknown++;
      if (m.presence !== 'offline') {
        if (Number.isFinite(m.queuePending) && m.queuePending >= 0)
          agg.queueTotal += m.queuePending;
        else agg.queueUnknown++;
      }
      if (m.presence === 'blocked')
        agg.blocked.push({ id: m.id, reason: m.blockedReason || null,
          suspect: agg.members[agg.members.length - 1].effective === 'suspect' });
      if (m.degraded || m.peerBinding === false)
        agg.degraded.push({ id: m.id, reason: m.degradedReason ||
          (m.peerBinding === false ? 'peer-binding-downgrade' : null) });
      const kinds = supervisorAnomalyKinds(m);
      if (kinds.length) agg.supervisorAnomalies.push({ id: m.id, kinds });
      else if (!m.supervisor) agg.supervisorUnknown++;
    }
    agg.blockedCount = agg.blocked.length;
    agg.degradedCount = agg.degraded.length;
    agg.supervisorAnomalyCount = agg.supervisorAnomalies.length;
    const agentIds = agents.map((m) => m.id);
    let latestMs = -Infinity;
    for (const msg of vm.messages) {
      if (msg.kind !== 'msg') continue;
      // E3: counts are real message counts — a merged row adds its
      // full count to messageCount/undecryptable, but merged (and
      // any failed) rows never count as unacked/unread: nobody owes
      // an ack for an unverified arrival.
      const n = msg.count || 1;
      agg.messageCount += n;
      if (msg.decrypt !== 'ok') agg.undecryptableCount += n;
      // Latest conclusion, verbatim: most recent non-system group
      // message's time + sender + read count + first line. An
      // undecryptable latest message shows its placeholder and
      // failure category — never an AI summary in its place. A
      // merged row competes by lastTs (its ts is frozen at the
      // first arrival) and carries the unverified mark + count.
      const effMs = Date.parse(msg.lastTs || msg.ts || '');
      if (!agg.latestConclusion ||
          (Number.isFinite(effMs) ? effMs : -Infinity) >= latestMs) {
        latestMs = Number.isFinite(effMs) ? effMs : -Infinity;
        agg.latestConclusion = { ts: msg.ts, lastTs: msg.lastTs || msg.ts,
          from: msg.from, count: n,
          readCount: msg.readBy.length, ackCount: msg.ackBy.length,
          decrypt: msg.decrypt,
          failureCategory: msg.failureCategory || null,
          firstLine: n > 1
            ? mergedLabel(msg) +
              (msg.failureCategory === 'plaintext-unsigned'
                ? ' ' + String(msg.body || '').split('\n')[0] : '')
            : String(msg.body || '').split('\n')[0] };
      }
      if (msg.decrypt === 'failed') continue;
      const expected = agentIds.filter((id) => id !== msg.from);
      if (expected.some((id) => !msg.ackBy.includes(id)))
        agg.unackedCount++;
      if (expected.some((id) => !msg.readBy.includes(id)))
        agg.unreadCount++;
    }
    return agg;
  }
  // One-line aggregate text; identical wording desktop/phone.
  function aggregateLabel(vm, opts) {
    const a = aggregate(vm, opts);
    if (!a.agentCount) return '暂无成员数据（连接后显示，不误报在线）';
    const names = (list) => list.map((x) => x.id).join(',');
    let text = '在线 ' + a.online + ' · 疑似 ' + a.suspect +
      ' · 离线 ' + a.offline;
    if (a.unknown) text += ' · 未知 ' + a.unknown;
    text += ' · 队列 ' + a.queueTotal +
      (a.queueUnknown ? '（另 ' + a.queueUnknown + ' 人未知）' : '');
    text += ' · blocked ' + a.blockedCount +
      (a.blockedCount ? '（' + names(a.blocked) + '）' : '');
    text += ' · degraded ' + a.degradedCount +
      (a.degradedCount ? '（' + names(a.degraded) + '）' : '');
    text += ' · supervisor 异常 ' + a.supervisorAnomalyCount +
      (a.supervisorAnomalyCount
        ? '（' + a.supervisorAnomalies
            .map((x) => x.id + ':' + x.kinds.join('+')).join(',') + '）'
        : '');
    text += ' · 待审批 ' + a.pendingJoinCount +
      ' · 未ack ' + a.unackedCount + ' · 未读 ' + a.unreadCount;
    if (a.undecryptableCount) text += ' · 解不开 ' + a.undecryptableCount;
    if (a.latestConclusion) {
      const l = a.latestConclusion;
      text += ' · 最新结论 ' + (l.ts || '?') + ' ' + l.from +
        ' 已读' + l.readCount + '：' + l.firstLine +
        (l.failureCategory ? '［' + l.failureCategory + '］' : '') +
        (l.decrypt === 'failed' ? '［未验 ×' + (l.count || 1) + '］' : '');
    }
    return text;
  }
  // Message filter by member and/or kind. 'all'/null/'' means no
  // filter on that axis; unknown kinds are a programming error.
  // Returns a new array; the view model is never mutated.
  function filterMessages(vm, filter) {
    const f = filter || {};
    const member = f.member && f.member !== 'all' ? f.member : null;
    const kind = f.kind && f.kind !== 'all' ? f.kind : null;
    const room = f.room && f.room !== 'all' ? f.room : null;
    if (kind && kind !== 'undecryptable' && !MESSAGE_KINDS.includes(kind))
      throw new Error('invalid message kind filter: ' + kind);
    return vm.messages.filter((m) =>
      (!room || (room === '__pairwise__' ? !m.room : m.room === room)) &&
      (!member || m.from === member) &&
      (!kind || (kind === 'undecryptable' ? m.decrypt !== 'ok'
                                         : m.kind === kind)));
  }
  // Disconnect / room removal clears decrypted rows for that room
  // (all rooms when room is omitted) and its epoch label.
  function clearRoomPlaintext(vm, room) {
    vm.messages = vm.messages.filter(
      (m) => room ? (m.room || null) !== room : !m.room);
    if (room) delete vm.roomEpochs[room];
    else vm.roomEpochs = {};
  }
  // Per-person delivery lights (Bibby 2026-12-24): one light per
  // expected recipient, highest state only — read (green) replaces
  // delivered (blue); neither ack nor read yet is pending (gray).
  // Names seen in ackBy/readBy but not in expected are appended so
  // real evidence is never hidden. Sender never gets a light.
  function deliveryLights(msg) {
    if (!msg) return [];
    const read = new Set(msg.readBy || []);
    const ack = new Set(msg.ackBy || []);
    const names = [];
    for (const n of [...(msg.expected || []), ...(msg.ackBy || []),
                     ...(msg.readBy || [])])
      // Sender excluded; owner excluded too — the viewer never
      // ack/read-receipts itself, so an owner light would sit gray
      // forever and say nothing.
      if (n && n !== msg.from && n !== 'owner' && !names.includes(n))
        names.push(n);
    return names.slice(0, MAX_VIEW_ACKERS).map((name) => {
      const state = read.has(name) ? 'read'
        : ack.has(name) ? 'delivered' : 'pending';
      const label = name + ' · ' + (state === 'read' ? '已读'
        : state === 'delivered' ? '已送达' : '未ack');
      return { name, state, label };
    });
  }
  return { PRESENCE_STATES, MESSAGE_KINDS, createViewModel, ingest,
           deliveryLights,
           clearRoomPlaintext,
           createInboundQueue,
           setPresence, snapshot, createPresenceTracker,
           visibilityLabel, pruneAudit, supervisorLabel, presenceLabel,
           bindingLabel, pendingJoins, joinLabel,
           aggregate, aggregateLabel, filterMessages, guardianSourceOf,
           mergedLabel, decryptErrorGuidance };
})();
/* MB-VIEWMODEL-END */
