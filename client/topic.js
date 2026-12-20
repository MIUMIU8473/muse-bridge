// Reject documentation placeholder topics copied verbatim: everyone
// who copies the example would share one known public topic.
function isPlaceholderTopic(topic) {
  if (typeof topic !== 'string') return false;
  if (/<[^>]*>/.test(topic)) return true;
  const segments = topic.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const joined = segments.join('-');
  return /(^|-)replace-with(-|$)/.test(joined) ||
    segments.some(w => ['changeme', 'placeholder', 'example'].includes(w)) ||
    /(^|-)change-me(-|$)/.test(joined) ||
    /(^|-)your(-[a-z0-9]+)*-topic(-|$)/.test(joined);
}
function topicError(topic) {
  // Non-string / blank / padded / over-long / wildcard / control
  // values read as unset (G25): '+'/'#' would subscribe beyond the
  // private topic, control chars corrupt logs and matching.
  if (typeof topic !== 'string' || topic.trim() === '' ||
      topic !== topic.trim() || /[+#\u0000-\u001f\u007f]/.test(topic))
    return '未设置 MB_TOPIC（私密话题）';
  if (topic.length > 1024) return 'MB_TOPIC 过长（上限 1024）';
  if (isPlaceholderTopic(topic))
    return 'MB_TOPIC 还是文档占位值，请换成你自己的私密话题（见 INSTALL.md）';
  return null;
}
module.exports = { isPlaceholderTopic, topicError };
