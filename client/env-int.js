// Strict numeric env parsing. parseInt("0abc") === 0 silently turned
// a typo into "disable the replay window" (fail-open). Only a plain
// non-negative integer literal is accepted; anything else (empty,
// float, spaces, sign, trailing junk, unsafe magnitude, below the
// field minimum) falls back to the default with a warning naming
// the field and the raw value. Unset means default, no warning.
// Literal "0" keeps its documented per-field meaning.
function envInt(env, name, fallback, opts = {}) {
  const min = opts.min ?? 0;
  const raw = env ? env[name] : undefined;
  if (raw === undefined) return fallback;
  const warn = () => console.error(
    `[env] ${name}=${JSON.stringify(String(raw))} 不是合法非负整数，回退默认 ${fallback}`);
  if (!/^[0-9]+$/.test(String(raw))) { warn(); return fallback; }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < min) { warn(); return fallback; }
  return n;
}
module.exports = { envInt };
