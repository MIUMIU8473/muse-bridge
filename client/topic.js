// Reject documentation placeholder topics copied verbatim: everyone
// who copies the example would share one known public topic.
function isPlaceholderTopic(topic) {
  return typeof topic === 'string' &&
    (/replace-with/i.test(topic) || /<[^>]*>/.test(topic));
}
function topicError(topic) {
  if (!topic) return '未设置 MB_TOPIC（私密话题）';
  if (isPlaceholderTopic(topic))
    return 'MB_TOPIC 还是文档占位值，请换成你自己的私密话题（见 INSTALL.md）';
  return null;
}
module.exports = { isPlaceholderTopic, topicError };
