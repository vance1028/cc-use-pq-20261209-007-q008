import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildCapsule, readCapsule } from '../capsule/codec.mjs';
import { U64_MAX } from '../capture/layout.mjs';

const documents = [
  { id: '12'.repeat(32), artifactSha256: 'fe'.repeat(32), kind: 'document', elapsedNs: '0', completed: true },
  { id: '20'.repeat(32), artifactSha256: 'f3'.repeat(32), kind: 'skill', elapsedNs: null, completed: false },
];

function alter(bytes, mutator) {
  const manifest = JSON.parse(bytes.toString());
  mutator(manifest);
  return Buffer.from(JSON.stringify(manifest) + '\n');
}

test('canonical capsule verifies across in-memory JSON key insertion order', () => {
  const { bytes, manifest } = buildCapsule(documents);
  const { id, artifactSha256, kind, elapsedNs, completed } = documents[0];
  const shuffled = { completed, elapsedNs, kind, artifactSha256, id };
  const rebuilt = buildCapsule([shuffled, documents[1]]);
  assert.deepEqual(bytes, rebuilt.bytes);
  assert.deepEqual(readCapsule(bytes), manifest);
  assert.equal(manifest.format, 'relay-capsule/1');
  assert.match(manifest.capsuleId, /^[0-9a-f]{64}$/u);
  assert.equal(manifest.handoffs[0].elapsedNs, '0');
  assert.equal(manifest.handoffs[1].elapsedNs, null);
  const empty = buildCapsule([]);
  assert.deepEqual(readCapsule(empty.bytes).handoffs, []);
  assert.notEqual(empty.manifest.capsuleId, manifest.capsuleId);
});

test('verified portable evidence rejects extra fields, incorrect sorting and loose time representations', () => {
  const { bytes } = buildCapsule(documents);
  assert.throws(() => readCapsule(alter(bytes, manifest => manifest.caseLabel = 'outside the envelope')),
    { code: 'CAPSULE_FIELDS' });
  assert.throws(() => readCapsule(alter(bytes, manifest => manifest.handoffs[0].label = 'local alias')),
    { code: 'CAPSULE_FIELDS' });
  assert.throws(() => buildCapsule([...documents].reverse()), { code: 'CAPSULE_ORDER' });
  assert.throws(() => buildCapsule([documents[0], documents[0]]), { code: 'CAPSULE_ORDER' });
  assert.throws(() => buildCapsule(null), { code: 'CAPSULE_COUNT' });
  for (const elapsedNs of [0, '-1', '00', '1e3', '0\n', '18446744073709551616']) {
    assert.throws(() => buildCapsule([{ ...documents[0], elapsedNs }]), { code: 'CAPSULE_TIME' });
  }
  const edge = buildCapsule([{ ...documents[0], elapsedNs: U64_MAX.toString() }]);
  assert.equal(readCapsule(edge.bytes).handoffs[0].elapsedNs, U64_MAX.toString());
  assert.throws(() => buildCapsule([{ ...documents[0], kind: 'memory' }]), { code: 'CAPSULE_KIND' });
  assert.throws(() => buildCapsule([{ ...documents[0], completed: 'yes' }]), { code: 'CAPSULE_COMPLETION' });
});

test('verification rejects tampered portable evidence and noncanonical duplicate members', () => {
  const { bytes } = buildCapsule(documents);
  assert.throws(() => readCapsule(alter(bytes, manifest => manifest.handoffs[1].completed = true)),
    { code: 'CAPSULE_CHECKSUM' });
  assert.throws(() => readCapsule(alter(bytes, manifest => manifest.format = 'relay-capsule/2')),
    { code: 'CAPSULE_FORMAT' });
  assert.throws(() => readCapsule(alter(bytes, manifest => manifest.capsuleId = '0'.repeat(63))),
    { code: 'CAPSULE_DIGEST' });
  assert.throws(() => readCapsule(Buffer.concat([Buffer.from(' '), bytes])), { code: 'CAPSULE_CANONICAL' });
  assert.throws(() => readCapsule(Buffer.from(bytes.toString().replace('"format":', '"format":"old","format":'))),
    { code: 'CAPSULE_CANONICAL' });
  assert.throws(() => readCapsule(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), bytes])),
    { code: 'CAPSULE_JSON' });
  assert.throws(() => readCapsule(Buffer.from([0xfe])), { code: 'CAPSULE_JSON' });
});
