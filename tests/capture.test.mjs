import assert from 'node:assert/strict';
import { test } from 'node:test';
import { crc32 } from 'node:zlib';
import { HEADER_BYTES, MAX_CAPTURE_BYTES, MAX_CAPTURE_EVENTS, U64_MAX } from '../capture/layout.mjs';
import { readCapture } from '../capture/read.mjs';
import {
  declare, DIGEST, LEFT, offer, packet, RIGHT, sender, start, stop, sync, T1, take, TICK, WALL,
} from '../fixtures/synthetic.mjs';

function fixHeaderCrc(buffer) {
  const checksum = crc32(buffer.subarray(0, 32));
  if (buffer[5] === 1) {
    buffer.writeUInt32LE(checksum, 32);
  } else {
    buffer.writeUInt32BE(checksum, 32);
  }
}

function fixFirstFrameCrc(buffer) {
  const length = buffer[5] === 1 ? buffer.readUInt32LE(36) : buffer.readUInt32BE(36);
  const end = HEADER_BYTES + length - 4;
  const checksum = crc32(buffer.subarray(36, end));
  if (buffer[5] === 1) {
    buffer.writeUInt32LE(checksum, end);
  } else {
    buffer.writeUInt32BE(checksum, end);
  }
}

test('mixed-endian records decode to identical typed values with exact large counters', () => {
  const records = [
    sync(0), declare(1, { label: '目录—α' }), offer(7), take(11, T1, 1),
    start(12, 42, 4), stop(19, 42, 2),
  ];
  const linux = readCapture(packet(LEFT, records));
  const other = readCapture(packet(RIGHT, records, { order: 'big' }));
  assert.equal(linux.stream, LEFT);
  assert.equal(other.stream, RIGHT);
  assert.equal(linux.order, 'little');
  assert.equal(other.order, 'big');
  assert.equal(linux.frequency, 1_000_000_000);
  assert.equal(linux.version, 1);
  assert.equal(linux.count, records.length);
  assert.deepEqual(linux.events, other.events);
  assert.deepEqual(linux.events[0], { kind: 'sync', sequence: 1, tick: TICK, wallNs: WALL, offset: 36 });
  assert.equal(linux.events[1].offset, 68);
  assert.equal(linux.events[1].label, '目录—α');
  assert.equal(linux.events[1].artifactKind, 'document');
  assert.equal(linux.events[1].digest, DIGEST);
  assert.deepEqual(linux.events[2], {
    sequence: 3, tick: TICK + 7n, offset: 143, kind: 'offer', ticket: T1, handle: 1,
  });
  assert.equal(linux.events[3].sequence, 4);
  assert.equal(linux.events[4].run, 42);
  assert.equal(linux.events[4].takeSequence, 4);
  assert.equal(linux.events[5].outcome, 'cancelled');
});

test('input and format bounds reject the earliest invalid envelope', () => {
  assert.throws(() => readCapture(new Uint8Array(36)), { code: 'INPUT' });
  assert.throws(() => readCapture(Buffer.alloc(MAX_CAPTURE_BYTES + 1)), { code: 'CAPTURE_SIZE' });
  assert.throws(() => readCapture(Buffer.alloc(35)), { code: 'TRUNCATED_HEADER' });
  const original = sender();
  const wrongMagic = Buffer.from(original);
  wrongMagic[0] = 0;
  assert.throws(() => readCapture(wrongMagic), { code: 'MAGIC' });
  const newer = Buffer.from(original);
  newer[4] = 2;
  assert.throws(() => readCapture(newer), { code: 'VERSION' });
  const unknownEndianness = Buffer.from(original);
  unknownEndianness[5] = 3;
  assert.throws(() => readCapture(unknownEndianness), { code: 'BYTE_ORDER' });
  const reserved = Buffer.from(original);
  reserved[6] = 32;
  fixHeaderCrc(reserved);
  assert.throws(() => readCapture(reserved), { code: 'RESERVED' });
  const impossibleCount = Buffer.from(original);
  impossibleCount.writeUInt32LE(MAX_CAPTURE_EVENTS + 1, 28);
  fixHeaderCrc(impossibleCount);
  assert.throws(() => readCapture(impossibleCount), { code: 'RECORD_COUNT' });
  assert.throws(() => readCapture(packet(LEFT, [sync(0)], { frequency: 999 })), { code: 'FREQUENCY' });
});

test('record CRC detects a payload changed within an otherwise valid file', () => {
  const original = sender();
  const badHeader = Buffer.from(original);
  badHeader[24] ^= 1;
  assert.throws(() => readCapture(badHeader), error => {
    assert.equal(error.code, 'CRC');
    assert.equal(error.details.offset, 0);
    return true;
  });
  const badRecord = Buffer.from(original);
  badRecord[HEADER_BYTES + 21] ^= 1;
  assert.throws(() => readCapture(badRecord), error => {
    assert.equal(error.code, 'CRC');
    assert.equal(error.details.offset, HEADER_BYTES);
    assert.notEqual(error.details.expected, error.details.actual);
    return true;
  });
  assert.equal(readCapture(original).count, 4);
});

test('short, excessive and trailing frame extents are diagnosed independently', () => {
  const original = sender();
  assert.throws(() => readCapture(original.subarray(0, -1)), { code: 'TRUNCATED_FRAME' });
  assert.throws(() => readCapture(original.subarray(0, 50)), { code: 'TRUNCATED_CAPTURE' });
  const tooShort = Buffer.from(original);
  tooShort.writeUInt32LE(23, HEADER_BYTES);
  assert.throws(() => readCapture(tooShort), { code: 'FRAME_LENGTH' });
  const tooLong = Buffer.from(original);
  tooLong.writeUInt32LE(513, HEADER_BYTES);
  assert.throws(() => readCapture(tooLong), { code: 'FRAME_LENGTH' });
  const trailing = Buffer.concat([original, Buffer.from([0])]);
  assert.throws(() => readCapture(trailing), error => {
    assert.equal(error.code, 'TRAILING_CAPTURE');
    assert.deepEqual(error.details, { offset: original.length, extra: 1 });
    return true;
  });
});

test('a newly computed CRC cannot make skipped sequence or malformed fields valid', () => {
  const jumped = packet(LEFT, [sync(0)], { order: 'big' });
  jumped.writeUInt32BE(7, HEADER_BYTES + 8);
  fixFirstFrameCrc(jumped);
  assert.throws(() => readCapture(jumped), error => {
    assert.equal(error.code, 'SEQUENCE');
    assert.equal(error.details.expectedSequence, 1);
    assert.equal(error.details.sequence, 7);
    return true;
  });
  assert.throws(() => readCapture(packet(LEFT, [sync(4), sync(3)])), { code: 'TICK_ORDER' });
  const flagged = packet(LEFT, [sync(2)]);
  flagged[41] = 4;
  fixFirstFrameCrc(flagged);
  assert.throws(() => readCapture(flagged), { code: 'RESERVED' });
  const unknown = packet(LEFT, [{ ...sync(3), kind: 19 }]);
  assert.throws(() => readCapture(unknown), { code: 'RECORD_TYPE' });
  assert.throws(() => readCapture(packet(LEFT, [{ ...sync(0), payload: () => Buffer.alloc(9) }])),
    { code: 'PAYLOAD_LENGTH' });
  assert.throws(() => readCapture(packet(LEFT, [{ ...sync(0), payload: () => Buffer.alloc(7) }])),
    { code: 'TRUNCATED' });
});

test('artifact declarations require valid display text, enum values and identifiers', () => {
  const read = options => readCapture(packet(LEFT, [declare(0, options)]));
  assert.throws(() => read({ label: '' }), { code: 'LABEL_LENGTH' });
  assert.throws(() => read({ label: '汉'.repeat(41) }), { code: 'LABEL_LENGTH' });
  assert.equal(read({ label: '汉'.repeat(40) }).events[0].label, '汉'.repeat(40));
  assert.throws(() => read({ label: Buffer.from([0xff, 0xfe]) }), { code: 'ENCODING' });
  assert.throws(() => read({ label: 'report\rreplaced' }), { code: 'LABEL_TEXT' });
  assert.throws(() => read({ label: ' workspace' }), { code: 'LABEL_TEXT' });
  assert.throws(() => read({ label: 'ab\u202ecd' }), { code: 'LABEL_TEXT' });
  assert.throws(() => read({ handle: 0 }), { code: 'EMPTY_ID' });
  assert.throws(() => read({ digest: '00'.repeat(32) }), { code: 'EMPTY_ID' });
  assert.throws(() => read({ visibility: 2 }), { code: 'ENUM' });
  assert.throws(() => read({ artifact: 6 }), { code: 'ENUM' });
  assert.throws(() => readCapture(packet(LEFT, [take(0, '00'.repeat(16))])), { code: 'EMPTY_ID' });
  assert.equal(readCapture(packet(LEFT, [sync(0, U64_MAX)])).events[0].wallNs, U64_MAX);
});
