'use strict';
// PR-G offline triage (2026-12-23): read-only classification of a
// member's presence record (daemon status `presence[]` shape from
// PresenceTracker.evaluate) into an evidence-labelled category.
// Never claims a root cause the fields cannot prove: host
// replacement stays a candidate, missing fields stay undecided.
// Pure function, no I/O, no protocol change.
//
// Categories:
//  - online:            presence is a live state, not stale.
//  - intentional-stop:  supervisor reports an intentional stop.
//  - retained-lwt:      an LWT/retained offline marker is what we
//                       are looking at (degradedReason lwt-received,
//                       or unknown with an old lastSeen and no
//                       supervisor evidence).
//  - heartbeat-stopped: offline + stale + frozen lastSeen; the
//                       heartbeat really stopped, cause unknown.
//  - host-replacement-candidate: heartbeat stopped AND supervisor
//                       state is stale AND a systemd-class guardian
//                       was in charge — consistent with the host
//                       wiping unit+process together, but only the
//                       member's own logs can confirm it.
//  - insufficient-evidence: fields needed to tell the above apart
//                       are missing; do not guess.
const SYSTEMD_GUARDIANS = new Set(['systemd-system', 'systemd-user']);

function classifyOffline(m) {
  const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v);
  if (!isObj(m) || typeof m.presence !== 'string')
    return { category: 'insufficient-evidence',
      evidence: ['presence 字段缺失或形状不对'],
      next: '先拿到 daemon status 的 presence 记录再分诊，不猜' };
  const sup = isObj(m.supervisor) ? m.supervisor : null;
  const ageMin = Number.isFinite(m.lastSeenAgeMs)
    ? Math.round(m.lastSeenAgeMs / 60000) : null;
  const seen = m.lastSeen ? 'lastSeen=' + m.lastSeen +
    (ageMin !== null ? '（约 ' + ageMin + ' 分钟前）' : '')
    : m.degradedReason === 'lwt-received'
      ? 'lastSeen未知（LWT签名=连接时刻非死亡时刻）'
      : 'lastSeen 缺失';
  // A stale supervisor record's intentionalStop is residue from an
  // earlier stop, not evidence about this outage: when the
  // supervisor heartbeat itself is stale, fall through to the
  // offline categories and label the residue in evidence instead
  // of misjudging a dead seat as intentionally stopped
  // (2026-12-28 00:33 misjudgment class).
  const staleIntentional = !!(sup && sup.intentionalStop &&
    m.supervisorStale);
  if (sup && sup.intentionalStop && !staleIntentional)
    return { category: 'intentional-stop',
      evidence: ['supervisor.intentionalStop=true', seen],
      next: '有意停机，不按掉线处理；恢复时正常启动即可' };
  if (m.presence !== 'offline' && m.presence !== 'unknown' && !m.stale)
    return { category: 'online',
      evidence: ['presence=' + m.presence, 'stale=false', seen],
      next: '在线，无需动作' };
  if (m.degradedReason === 'lwt-received')
    return { category: 'retained-lwt',
      evidence: ['degradedReason=lwt-received', 'presence=' + m.presence, seen,
        ...(typeof m.lwtReceivedAt === 'string' && m.lwtReceivedAt
          ? ['lwtReceivedAt=' + m.lwtReceivedAt] : [])],
      next: '看到的是 LWT/retained 离线标记；等成员新心跳覆盖，或请其读回 connectedSince 对照' };
  if (m.presence === 'offline' && m.stale && m.lastSeen) {
    const ev = ['presence=offline', 'stale=true', seen];
    if (m.supervisorStale) ev.push('supervisorStale=true');
    if (staleIntentional)
      ev.push('intentionalStop=true（supervisor 记录陈旧，按残留处理）');
    if (typeof m.guardianSource === 'string')
      ev.push('guardianSource=' + m.guardianSource);
    if (m.supervisorStale && SYSTEMD_GUARDIANS.has(m.guardianSource))
      return { category: 'host-replacement-candidate', evidence: ev,
        next: '心跳与 supervisor 状态同停、守护为 systemd 类，与宿主替换冲 unit 一致但不定版；成员恢复后读回 connectedSince/unit 是否重装对照时间点' };
    return { category: 'heartbeat-stopped', evidence: ev,
      next: '心跳属实停止、根因未定；成员恢复后读回 connectedSince/supervisor 记录与 presence seq 对照 lastSeen' };
  }
  if (m.presence === 'unknown' && m.lastSeen && !sup)
    return { category: 'retained-lwt',
      evidence: ['presence=unknown', seen, '无 supervisor 字段'],
      next: '多半是 retained 标记口径；等新心跳，或请成员上线读回 connectedSince' };
  return { category: 'insufficient-evidence',
    evidence: ['presence=' + m.presence, 'stale=' + !!m.stale, seen],
    next: '判据字段不足不定版；补 presence/supervisor/guardianSource 读回再分诊' };
}

const LABELS = {
  'online': '在线',
  'intentional-stop': '有意停机',
  'retained-lwt': 'retained-LWT 口径',
  'heartbeat-stopped': '心跳停（根因未定）',
  'host-replacement-candidate': '宿主替换候选（不定版）',
  'insufficient-evidence': '证据不足（不定版）',
};

module.exports = { classifyOffline, LABELS };
