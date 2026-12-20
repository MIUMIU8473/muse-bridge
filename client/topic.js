// Reject documentation placeholder topics copied verbatim: everyone
// who copies the example would share one known public topic.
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
  // G44: explicit loop -- hijacked some/includes cannot flip this.
  const words = ['changeme', 'placeholder', 'example'];
  for (let i = 0; i < segments.length; i++)
    for (let j = 0; j < words.length; j++)
      if (segments[i] === words[j]) return true;
  return false;
}
// G57 invisible set beyond Cf: C1 controls, NBSP and the other
// Unicode space separators (Zs except plain space), line/paragraph
// separators, and blank/filler/variation-selector characters.
// They render as nothing (or a gap) in logs and config, so two
// seats can believe they share one topic while subscribing to
// different ones. Fixed wording, the topic is never echoed.
const INVISIBLE_RE =
  /[\u0080-\u009f\u00a0\u034f\u115f\u1160\u1680\u17b4\u17b5\u2000-\u200a\u2028\u2029\u202f\u205f\u2800\u3000\u3164\uffa0\ufe00-\ufe0f\u{E0100}-\u{E01EF}]|\p{Cf}/u;
function topicError(topic) {
  // Non-string / blank / padded / over-long / wildcard / control
  // values read as unset (G25): '+'/'#' would subscribe beyond the
  // private topic, control chars corrupt logs and matching.
  if (typeof topic !== 'string' || topic.trim() === '' ||
      topic !== topic.trim() || /[+#\u0000-\u001f\u007f]/.test(topic))
    return '未设置 MB_TOPIC（私密话题）';
  if (topic.length > 1024) return 'MB_TOPIC 过长（上限 1024）';
  // G44: $share/$SYS-style reserved topics, empty levels and
  // invisible format (Cf) characters are rejected -- an existing
  // such topic must be renamed on every seat at once.
  // G57: the invisible set above joins Cf here.
  if (topic[0] === '$' || topic[0] === '/' ||
      topic[topic.length - 1] === '/' || topic.indexOf('//') !== -1 ||
      INVISIBLE_RE.test(topic))
    return 'MB_TOPIC 格式不对（不能以 $ 开头、含空层级或不可见字符）';
  // G57: minimum length 16 code points (not UTF-16 units, so a
  // surrogate pair counts once) -- a short topic is a guessable
  // shared secret. Existing short topics must be renamed on
  // every seat at once, like the G44 renames. Never echoed.
  if ([...topic].length < 16)
    return 'MB_TOPIC 太短（至少 16 个字符，请换更长的私密话题）';
  if (isPlaceholderTopic(topic))
    return 'MB_TOPIC 还是文档占位值，请换成你自己的私密话题（见 INSTALL.md）';
  return null;
}
module.exports = { isPlaceholderTopic, topicError };
