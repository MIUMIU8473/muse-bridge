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
  if (!topic) return '未设置 MB_TOPIC（私密话题）';
  if (isPlaceholderTopic(topic))
    return 'MB_TOPIC 还是文档占位值，请换成你自己的私密话题（见 INSTALL.md）';
  return null;
}
module.exports = { isPlaceholderTopic, topicError };
