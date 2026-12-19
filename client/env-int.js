// Strict numeric env parsing. parseInt("0abc") === 0 silently turned
// a typo into "disable the replay window" (fail-open). Only a plain
// non-negative integer literal is accepted; anything else (empty,
// float, spaces, sign, trailing junk, unsafe magnitude, below the
// field minimum) falls back to the default with a warning naming
// the field only (raw value never logged). Unset means default, no warning.
// Literal "0" keeps its documented per-field meaning.
const warned = new Set();
function envInt(env, name, fallback, opts = {}) {
  const min = opts.min ?? 0;
  // Timer fields must stay within setTimeout's 32-bit range or Node
  // overflows them to 1ms; non-timer fields pass max: Infinity.
  const max = opts.max ?? 2147483647;
  const raw = env ? env[name] : undefined;
  if (raw === undefined || raw === '') return fallback; // unset
  const warn = () => {
    const key = name + '=' + String(raw);
    if (warned.has(key)) return;
    warned.add(key);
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
    warned.add(key);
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
  const min = opts.min ?? 0, max = opts.max ?? 2147483647;
  if (!/^(0|[1-9][0-9]*)$/.test(String(raw))) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= min && n <= max ? n : null;
}
// Boolean env: only literal "1"/"0" count. Anything else keeps the
// documented default (semantics unchanged) but warns once, so
// MB_GROUP_AUTO_ROTATE=false no longer silently stays enabled.
function envBool(env, name, defaultValue) {
  const raw = env ? env[name] : undefined;
  if (raw === undefined || raw === '') return defaultValue;
  if (raw === '1') return true;
  if (raw === '0') return false;
  const key = name + '=' + String(raw);
  if (!warned.has(key)) {
    warned.add(key);
    // Name the variable only: the raw value never enters logs
    // (it may be a pasted secret, and the name is what to fix).
    console.error(`[env] ${name} 不是 1/0，按默认 ${defaultValue ? '1(开)' : '0(关)'} 处理`);
  }
  return defaultValue;
}
module.exports = { envInt, cliInt, envBool };
