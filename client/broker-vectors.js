// Shared placeholder-broker vectors: client/broker.js and the owner web
// mirror must agree on every entry.
module.exports = [
  ['wss://broker.example.com:8084/mqtt', true],
  ['wss://example.org/mqtt', true],
  ['wss://mqtt.example.net/mqtt', true],
  ['wss://<your-broker>/mqtt', true],
  ['wss://replace-with-broker/mqtt', true],
  ['wss://broker.emqx.io:8084/mqtt', false],
  ['wss://exampleton.example.io/mqtt', false],
  ['ws://localhost:1883', false],
  ['wss://broker.example.com./mqtt', true],
  ['wss://example.org./mqtt', true],
  ['wss://example.com.evil.io/mqtt', false],
  ['wss://notexample.com/mqtt', false],
];
