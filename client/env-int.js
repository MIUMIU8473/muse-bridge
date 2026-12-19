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
