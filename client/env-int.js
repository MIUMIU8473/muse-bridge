// Strict numeric env parsing. parseInt("0abc") === 0 silently turned
// a typo into "disable the replay window" (fail-open). Only a plain
// non-negative integer literal is accepted; anything else (empty,
// float, spaces, sign, trailing junk, unsafe magnitude, below the
// field minimum) falls back to the default with a warning naming
// the field only (raw value never logged). Unset means default, no warning.
// Literal "0" keeps its documented per-field meaning.
const warned = new Set();
// Bounded warn-once memory (G25): keys are per-field only (G32,
// raw values never spliced in), still capped so config churn
// cannot grow the set without bound. Past the cap, stop
// remembering (warnings may repeat) instead of growing.
const WARNED_CAP = 1024;
function rememberWarned(key) {
  if (warned.size < WARNED_CAP) warned.add(key);
}
// Direct-call opts guard (G25, tightened G43/G60): an absent
// (undefined) opts reads as defaults, but a present
// non-object/array/revoked opts — or any unreadable named
// field — falls back wholesale (envInt fallback / cliInt
// null), never degrades to default opts and parses anyway.
// G60④: a present min/max/clampMin/clampMax that is not a
// non-negative safe integer (decimal, negative, unsafe,
// non-number, crossed min>max / clampMin>clampMax) also falls
// back wholesale — the old delete-to-default let clamp bounds
// return decimals/negatives/past-max values. max=Infinity is
// the one exception (non-timer fields). allowZero counts only
// when strictly === true (G43).
// G32: only a plain identifier is a usable field name; anything
// else (non-string, empty, whitespace/control) reads as the
// fallback, and never reaches a warn line.
const validName = (name) =>
  typeof name === 'string' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(name);
// Warn once per field, naming the field only (G32): the raw
// value is never spliced into the log line or the warn key.
function warnOnce(key, line) {
  if (warned.has(key)) return;
  rememberWarned(key);
  console.error(line);
}
const safeRead = (o, k) => {
  try { return { ok: true, value: o[k] }; }
  catch { return { ok: false, value: undefined }; }
};
function normOpts(opts) {
  if (opts === undefined) return {};
  // G43: shape check is revoked-safe; a present non-object or
  // array opts is not default opts.
  let plain = false;
  try {
    plain = !!opts && typeof opts === 'object' && !Array.isArray(opts);
  } catch { plain = false; }
  if (!plain) return null;
  // G32/G43: snapshot the named fields exactly once; a
  // throwing getter is not default opts — callers fall back
  // wholesale (envInt fallback / cliInt null).
  const o = {};
  for (const f of ['min', 'max', 'clampMin', 'clampMax', 'allowZero']) {
    const r = safeRead(opts, f);
    if (!r.ok) return null;
    o[f] = r.value;
  }
  o.allowZero = o.allowZero === true;
  const bound = (v) => Number.isSafeInteger(v) && v >= 0;
  if (o.min !== undefined && !bound(o.min)) return null;
  if (o.max !== undefined && o.max !== Infinity && !bound(o.max))
    return null;
  if (o.clampMin !== undefined && !bound(o.clampMin)) return null;
  if (o.clampMax !== undefined && !bound(o.clampMax)) return null;
  if ((o.min ?? 0) > (o.max ?? 2147483647)) return null;
  if (o.clampMin !== undefined && o.clampMax !== undefined &&
      o.clampMin > o.clampMax) return null;
  return o;
}
function envInt(env, name, fallback, opts = {}) {
  // G43/G60④: fallback is caller code, not config — it must be
  // a non-negative safe integer, else a fixed TypeError (the
  // value itself is never spliced into a log line or returned
  // as config; a decimal/negative fallback would leak out as
  // the field value on every unset/malformed read).
  if (!Number.isSafeInteger(fallback) || fallback < 0)
    throw new TypeError('envInt fallback must be a non-negative safe integer');
  // G32: malformed name / hostile env getter all read as the
  // fallback; warn names the field only, never the raw value.
  if (!validName(name)) return fallback;
  opts = normOpts(opts);
  if (opts === null) return fallback; // present opts unreadable (G43)
  const min = opts.min ?? 0;
  // Timer fields must stay within setTimeout's 32-bit range or Node
  // overflows them to 1ms; non-timer fields pass max: Infinity.
  const max = opts.max ?? 2147483647;
  const warn = () => warnOnce('int:' + name,
    `[env] ${name} 不是合法非负整数，回退默认 ${fallback}`);
  let raw;
  try { raw = env ? env[name] : undefined; }
  catch (e) { warn(); return fallback; }
  if (raw === undefined || raw === '') return fallback; // unset
  // G43: a present raw must be a string; a number/boolean/
  // object is never String()-coerced into a legal literal
  // (its toString is not called at all).
  if (typeof raw !== 'string') { warn(); return fallback; }
  // "00"/"007" are not the literal "0": disabling a safety window
  // requires the exact string, anything else fails closed.
  if (!/^(0|[1-9][0-9]*)$/.test(raw)) { warn(); return fallback; }
  const n = Number(raw);
  // Clamp bounds (clampMin/clampMax): a legal positive integer
  // outside the bound is pulled to it, not rejected — config
  // typos must not crash the daemon or overflow a timer. Zero
  // keeps its per-field meaning first: allowZero fields return 0
  // (disabled), min>0 fields fall back to the default; zero is
  // never clamped up. Negatives are not legal literals and fall
  // back above. Clamp check precedes the safe/max rejection so
  // absurd magnitudes clamp instead of falling back. Warn once
  // per variable, naming the variable and clamped value only.
  if (n === 0) {
    if (opts.allowZero) return 0;
    // Zero is never clamped up: a positive clampMin without
    // allowZero makes 0 a fallback case, like min > 0.
    if (min > 0 || (opts.clampMin ?? 0) > 0) { warn(); return fallback; }
  }
  const warnClamp = (clamped) => {
    const key = 'clamp:' + name; // once per variable per process
    if (warned.has(key)) return;
    rememberWarned(key);
    console.error(`[env] ${name} 超出允许范围，已钳制为 ${clamped}`);
  };
  if (opts.clampMin !== undefined && n < opts.clampMin) {
    warnClamp(opts.clampMin); return opts.clampMin;
  }
  if (opts.clampMax !== undefined && n > opts.clampMax) {
    warnClamp(opts.clampMax); return opts.clampMax;
  }
  if (!Number.isSafeInteger(n) || n < min || n > max) { warn(); return fallback; }
  return n;
}
// Strict CLI integer: returns null on anything but a plain
// non-negative integer literal within [min, max].
function cliInt(raw, opts = {}) {
  if (typeof raw !== 'string') return null;
  opts = normOpts(opts);
  if (opts === null) return null; // present opts unreadable (G43)
  const min = opts.min ?? 0, max = opts.max ?? 2147483647;
  if (!/^(0|[1-9][0-9]*)$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= min && n <= max ? n : null;
}
// Boolean env: only literal "1"/"0" count. Anything else keeps the
// documented default (semantics unchanged) but warns once, so
// MB_GROUP_AUTO_ROTATE=false no longer silently stays enabled.
function envBool(env, name, defaultValue) {
  // Only ===true counts as default-on (G25): a truthy non-boolean
  // default must not leak out as the return value.
  defaultValue = defaultValue === true;
  // G32: malformed name / hostile env getter read as the
  // default, same口径 as envInt.
  if (!validName(name)) return defaultValue;
  const warn = () => warnOnce('bool:' + name,
    `[env] ${name} 不是 1/0，按默认 ${defaultValue ? '1(开)' : '0(关)'} 处理`);
  let raw;
  try { raw = env ? env[name] : undefined; }
  catch (e) { warn(); return defaultValue; }
  if (raw === undefined || raw === '') return defaultValue;
  if (raw === '1') return true;
  if (raw === '0') return false;
  // G43: a present non-string raw (or any other string) warns
  // naming the field only; it is never String()-coerced and
  // its toString is not called (G32 raw never spliced).
  warn();
  return defaultValue;
}
module.exports = { envInt, cliInt, envBool };
