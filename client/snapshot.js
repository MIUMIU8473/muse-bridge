'use strict';
// Shared getter/snapshot guards (dedup of the six local copies in
// group/groupwire/outbox/presence/visibility/audit).
//
// Equivalence audit at main 82160b3: group, groupwire, outbox and
// visibility carried byte-identical isObj/safeRead/shapeOf/
// safeIsObj/readStrict/snapshotFields. presence's readField was
// the same read + same fixed TypeError wording without the
// safeRead wrapper, and audit's tryRead/readStrict differed only
// in using a Symbol sentinel instead of an {ok,value} wrapper.
// All six therefore share the semantics below: each field is
// read exactly once, a throwing getter / revoked Proxy never
// echoes its original error (it may carry secret material), and
// strict reads surface a fixed TypeError naming the field only.
//
// The one real difference was snapshotParams' required-object
// wording: group used "<fn>: <kind> object required" (kind
// defaults to 'params', callers pass 'opts'), visibility used
// "<fn> 参数必须是对象". That stays explicit via opts.message /
// opts.kind instead of being silently unified.
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const safeRead = (o, k) => {
  try { return { ok: true, value: o[k] }; }
  catch { return { ok: false, value: undefined }; }
};
// true/false, null = revoked proxy (shape itself unreadable).
const shapeOf = (v) => {
  try { return isObj(v); } catch { return null; }
};
const safeIsObj = (v) => shapeOf(v) === true;
// Sentinel form for judgment surfaces that treat an unreadable
// field as not-provided instead of throwing (audit).
const UNREADABLE = Symbol('snapshot-unreadable');
function tryRead(obj, field) {
  try { return obj[field]; } catch (e) { return UNREADABLE; }
}
function readStrict(obj, field, label) {
  const r = safeRead(obj, field);
  if (!r.ok) throw new TypeError(label + '.' + field + ' unreadable');
  return r.value;
}
function snapshotFields(obj, fields, label) {
  const out = {};
  for (const f of fields) out[f] = readStrict(obj, f, label);
  return out;
}
// Snapshot opts/params: non-object (incl. explicit null/array)
// and any unreadable field are a fixed TypeError, original
// error never echoed. opts is either a kind string ('opts') or
// {kind, message}; message overrides the required-object
// wording verbatim for callers whose contract differs.
function snapshotParams(params, fields, fn, opts) {
  const o = typeof opts === 'string' ? { kind: opts } : (opts || {});
  const kind = o.kind || 'params';
  if (!safeIsObj(params))
    throw new TypeError(o.message || (fn + ': ' + kind + ' object required'));
  return snapshotFields(params, fields, fn + ' ' + kind);
}
module.exports = {
  isObj, safeRead, shapeOf, safeIsObj,
  UNREADABLE, tryRead, readStrict, snapshotFields, snapshotParams,
};
