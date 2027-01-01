// Shared placeholder-topic vectors: client/topic.js and the owner web
// mirror (MB.isPlaceholderTopic in owner/web/protocol.js) must agree on
// every entry, so a denylist edit in one place fails the other's test.
module.exports = [
  ['replace-with-shared-secret-topic', true],
  ['<your-topic>', true],
  ['mb-9f27-secret-42', false],
  ['mb-change-me-please', true],
  ['your-topic-here', true],
  ['example-topic-123', true],
  ['mb-exampleton-9f27', false],
  ['your-private-group-topic', true],
  ['example-topic.', true],
  ['mb-9f27-secret-42.', false],
];
