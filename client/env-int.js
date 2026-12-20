// Strict numeric env parsing. parseInt("0abc") === 0 silently turned
// a typo into "disable the replay window" (fail-open). Only a plain
// non-negative integer literal is accepted; anything else (empty,
// float, spaces, sign, trailing junk, unsafe magnitude, below the
// field minimum) falls back to the default with a warning naming
// the field only (raw value never logged). Unset means default, no warning.
// Literal "0" keeps its documented per-field meaning.
const warned = new Set();
// Bounded warn-once memory (G25): keys embed the raw value, so an
// unbounded set is a slow leak under config churn. Past the cap,
// stop remembering (warnings may repeat) instead of growing.
const WARNED_CAP = 1024;
function rememberWarned(key) {
  if (warned.size < WARNED_CAP) warned.add(key);
}
// Direct-call opts guard (G25): non-object/array opts read as
// defaults instead of throwing on property access; non-finite
// min/max/clamp bounds are ignored back to defaults (max may be
// Infinity by design for non-timer fields), and min>max is a
// broken range that reads as defaults, never a silent trap.
function normOpts(opts) {
  if (!opts || typeof opts !== 'object' || Array.isArray(opts)) return {};
  const o = { ...opts };
  const fin = (v) => typeof v === 'number' && Number.isFinite(v);
  if (o.min !== undefined && !fin(o.min)) delete o.min;
  if (o.max !== undefined && o.max !== Infinity && !fin(o.max))
    delete o.max;
  if (o.clampMin !== undefined && !fin(o.clampMin)) delete o.clampMin;
  if (o.clampMax !== undefined && !fin(o.clampMax)) delete o.clampMax;
  if ((o.min ?? 0) > (o.max ?? 2147483647)) { delete o.min; delete o.max; }
  if (o.clampMin !== undefined && o.clampMax !== undefined &&
      o.clampMin > o.clampMax) { delete o.clampMin; delete o.clampMax; }
  return o;
}
function envInt(env, name, fallback, opts = {}) {
  opts = normOpts(opts);
  const min = opts.min ?? 0;
  // Timer fields must stay within setTimeout's 32-bit range or Node
  // overflows them to 1ms; non-timer fields pass max: Infinity.
  const max = opts.max ?? 2147483647;
  const raw = env ? env[name] : undefined;
  if (raw === undefined || raw === '') return fallback; // unset
  const warn = () => {
    const key = name + '=' + String(raw);
    if (warned.has(key)) return;
    rememberWarned(key);
    // Name the variable only, same口径 as envBool: the raw value
    // never enters logs (it may be a pasted secret).
    console.error(
      `[env] ${name} 不是合法非负整数，回退默认 ${fallback}`);
  };
  // "00"/"007" are not the literal "0": disabling a safety window
  // requires the exact string, anything else fails closed.
  if (!/^(0|[1-9][0-9]*)$/.test(String(raw))) { warn(); return fallback; }
  const n = Number(raw);
  // Clamp bounds (clampMin/clampMax): a legal positive integer
  // outside the bound is pulled to it, not rejected — config
  // typos must not crash the daemon or overflow a timer. Zero
  // keeps its per-field meaning first: allowZero fields return 0
  // (disabled), min>0 fields fall back to the default; zero is
  // never clamped up. Negatives are not legal literals and fall
  // back above. Clamp check precedes the safe/max rejection so
  // absurd magnitudes clamp instead of falling back. Warn once
  // per variable+raw, naming the variable and clamped value only.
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
  const min = opts.min ?? 0, max = opts.max ?? 2147483647;
  if (!/^(0|[1-9][0-9]*)$/.test(String(raw))) return null;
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
  const raw = env ? env[name] : undefined;
  if (raw === undefined || raw === '') return defaultValue;
  if (raw === '1') return true;
  if (raw === '0') return false;
  const key = name + '=' + String(raw);
  if (!warned.has(key)) {
    rememberWarned(key);
    // Name the variable only: the raw value never enters logs
    // (it may be a pasted secret, and the name is what to fix).
    console.error(`[env] ${name} 不是 1/0，按默认 ${defaultValue ? '1(开)' : '0(关)'} 处理`);
  }
  return defaultValue;
}
module.exports = { envInt, cliInt, envBool };
