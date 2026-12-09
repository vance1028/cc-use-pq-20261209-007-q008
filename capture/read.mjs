import {
  ARTIFACT_KINDS, ByteReader, FRAME_OVERHEAD, HEADER_BYTES, MAX_CAPTURE_BYTES,
  MAX_CAPTURE_EVENTS, MAX_FRAME_BYTES, TYPE, WORK_OUTCOMES, reject, validateCrc,
} from './layout.mjs';

const VISIBILITY = Object.freeze(['local', 'shareable']);
const MAGIC = Buffer.from('CRLY');

function header(buffer) {
  if (buffer.length > MAX_CAPTURE_BYTES) {
    reject('CAPTURE_SIZE', 'Capture exceeds byte limit', { size: buffer.length });
  }
  if (buffer.length < HEADER_BYTES) {
    reject('TRUNCATED_HEADER', 'Capture has no complete header', { size: buffer.length });
  }
  if (!buffer.subarray(0, 4).equals(MAGIC)) {
    reject('MAGIC', 'Unrecognized capture signature', { offset: 0 });
  }
  const version = buffer[4];
  if (version !== 1) {
    reject('VERSION', 'Unsupported capture version', { version, offset: 4 });
  }
  const marker = buffer[5];
  if (marker !== 1 && marker !== 2) {
    reject('BYTE_ORDER', 'Unrecognized capture byte order', { marker, offset: 5 });
  }
  const little = marker === 1;
  validateCrc(buffer.subarray(0, HEADER_BYTES), little, 0);
  const reader = new ByteReader(buffer.subarray(6, HEADER_BYTES - 4), little, 6);
  reader.reserved(reader.u16(), 'Header flags');
  const stream = reader.identifier(16, 'Stream identifier');
  const frequency = reader.u32();
  if (frequency < 1_000 || frequency > 1_000_000_000) {
    reject('FREQUENCY', 'Counter frequency is outside the supported range', { frequency, offset: 24 });
  }
  const count = reader.u32();
  reader.done();
  if (count === 0 || count > MAX_CAPTURE_EVENTS) {
    reject('RECORD_COUNT', 'Capture has an unsupported record count', { count });
  }
  if (HEADER_BYTES + count * FRAME_OVERHEAD > buffer.length) {
    reject('TRUNCATED_CAPTURE', 'Minimum record lengths exceed the capture length', { count });
  }
  return { stream, order: little ? 'little' : 'big', frequency, count, little, version };
}

function readPayload(type, reader) {
  switch (type) {
    case TYPE.SYNC:
      return { kind: 'sync', wallNs: reader.u64() };
    case TYPE.DECLARE: {
      const handle = reader.nonzeroU32('Artifact handle');
      const artifactKind = reader.enumeration(ARTIFACT_KINDS, 'artifact kind');
      const visibility = reader.enumeration(VISIBILITY, 'visibility');
      const length = reader.u16();
      const digest = reader.identifier(32, 'Artifact digest');
      const label = reader.label(length);
      return { kind: 'declare', handle, artifactKind, visibility, digest, label };
    }
    case TYPE.OFFER:
    case TYPE.TAKE:
      return {
        kind: type === TYPE.OFFER ? 'offer' : 'take',
        ticket: reader.identifier(16, 'Handoff ticket'),
        handle: reader.nonzeroU32('Artifact handle'),
      };
    case TYPE.START:
      return { kind: 'start', run: reader.nonzeroU32('Work identifier'), takeSequence: reader.u32() };
    case TYPE.STOP:
      return {
        kind: 'stop',
        run: reader.nonzeroU32('Work identifier'),
        outcome: reader.enumeration(WORK_OUTCOMES, 'work outcome'),
      };
    default:
      reject('RECORD_TYPE', 'Unsupported record type', { type, offset: reader.offset - 16 });
  }
}

function readFrame(buffer, offset, little, expectedSequence, lastTick) {
  const lengthReader = new ByteReader(buffer.subarray(offset, offset + 4), little, offset);
  const length = lengthReader.u32();
  if (length < FRAME_OVERHEAD || length > MAX_FRAME_BYTES) {
    reject('FRAME_LENGTH', 'Record length is outside frame bounds', { offset, length });
  }
  if (length > buffer.length - offset) {
    reject('TRUNCATED_FRAME', 'Capture ends inside a record', { offset, length });
  }
  const frame = buffer.subarray(offset, offset + length);
  validateCrc(frame, little, offset);
  const reader = new ByteReader(frame.subarray(4, -4), little, offset + 4);
  const type = reader.byte();
  reader.reserved(reader.byte(), 'Record flags');
  reader.reserved(reader.u16(), 'Record alignment');
  const sequence = reader.u32();
  if (sequence !== expectedSequence) {
    reject('SEQUENCE', 'Expected consecutive record sequence', { offset, sequence, expectedSequence });
  }
  const tick = reader.u64();
  if (lastTick !== null && tick < lastTick) {
    reject('TICK_ORDER', 'Local counter moved backwards', { offset, sequence });
  }
  const payload = reader.bytes(reader.remaining());
  const payloadReader = new ByteReader(payload, little, offset + 20);
  const event = readPayload(type, payloadReader);
  payloadReader.done();
  return { next: offset + length, event: { ...event, sequence, tick, offset } };
}

export function readCapture(buffer) {
  if (!Buffer.isBuffer(buffer)) {
    reject('INPUT', 'Capture input must be a Buffer');
  }
  const { little, ...capture } = header(buffer);
  const events = [];
  let offset = HEADER_BYTES;
  let lastTick = null;
  for (let sequence = 1; sequence <= capture.count; sequence++) {
    const frame = readFrame(buffer, offset, little, sequence, lastTick);
    offset = frame.next;
    lastTick = frame.event.tick;
    events.push(frame.event);
  }
  if (offset !== buffer.length) {
    reject('TRAILING_CAPTURE', 'Bytes remain after the declared record count', {
      offset,
      extra: buffer.length - offset,
    });
  }
  return { ...capture, events };
}
