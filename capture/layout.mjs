import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';
import { crc32 } from 'node:zlib';

export const HEADER_BYTES = 36;
export const FRAME_OVERHEAD = 24;
export const MAX_CAPTURE_BYTES = 16 * 1024 * 1024;
export const MAX_CAPTURE_EVENTS = 100_000;
export const MAX_FRAME_BYTES = 512;
export const U64_MAX = (1n << 64n) - 1n;
export const DIGEST_PATTERN = /^[0-9a-f]{64}$/u;
export const ARTIFACT_KINDS = Object.freeze(['document', 'knowledge', 'skill']);
export const WORK_OUTCOMES = Object.freeze(['completed', 'failed', 'cancelled']);

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export const TYPE = Object.freeze({
  SYNC: 1,
  DECLARE: 2,
  OFFER: 3,
  TAKE: 4,
  START: 5,
  STOP: 6,
});

export class TraceError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'TraceError';
    this.code = code;
    this.details = details;
  }
}

export function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}

export function reject(code, message, details) {
  throw new TraceError(code, message, details);
}

export class ByteReader {
  constructor(buffer, littleEndian, offset = 0) {
    this.buffer = buffer;
    this.littleEndian = littleEndian;
    this.offset = offset;
    this.position = 0;
  }

  remaining() {
    return this.buffer.length - this.position;
  }

  require(size) {
    if (size > this.remaining()) {
      reject('TRUNCATED', 'Field exceeds remaining bytes', { offset: this.offset + this.position, size });
    }
  }

  byte() {
    this.require(1);
    return this.buffer[this.position++];
  }

  u16() {
    this.require(2);
    const value = this.littleEndian
      ? this.buffer.readUInt16LE(this.position)
      : this.buffer.readUInt16BE(this.position);
    this.position += 2;
    return value;
  }

  u32() {
    this.require(4);
    const value = this.littleEndian
      ? this.buffer.readUInt32LE(this.position)
      : this.buffer.readUInt32BE(this.position);
    this.position += 4;
    return value;
  }

  u64() {
    this.require(8);
    const value = this.littleEndian
      ? this.buffer.readBigUInt64LE(this.position)
      : this.buffer.readBigUInt64BE(this.position);
    this.position += 8;
    return value;
  }

  bytes(size) {
    this.require(size);
    const value = this.buffer.subarray(this.position, this.position + size);
    this.position += size;
    return value;
  }

  identifier(size, name) {
    const start = this.offset + this.position;
    const data = this.bytes(size);
    if (!data.some(byte => byte !== 0)) {
      reject('EMPTY_ID', name + ' must contain at least one nonzero byte', { offset: start });
    }
    return data.toString('hex');
  }

  enumeration(values, name) {
    const position = this.offset + this.position;
    const value = values[this.byte()];
    if (value === undefined) {
      reject('ENUM', 'Unsupported ' + name, { offset: position });
    }
    return value;
  }

  nonzeroU32(name) {
    const position = this.offset + this.position;
    const value = this.u32();
    if (value === 0) {
      reject('EMPTY_ID', name + ' must be positive', { offset: position });
    }
    return value;
  }

  label(size) {
    const offset = this.offset + this.position;
    if (size < 1 || size > 120) {
      reject('LABEL_LENGTH', 'Label must occupy 1 to 120 UTF-8 bytes', { offset });
    }
    const data = this.bytes(size);
    let value;
    try {
      value = utf8.decode(data);
    } catch {
      reject('ENCODING', 'Label is not valid UTF-8', { offset });
    }
    if (value.trim() !== value || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)) {
      reject('LABEL_TEXT', 'Label contains formatting characters or outer whitespace', { offset });
    }
    return value;
  }

  reserved(value, name) {
    if (value !== 0) {
      reject('RESERVED', name + ' must be zero', { offset: this.offset + this.position });
    }
  }

  done() {
    if (this.remaining() !== 0) {
      reject('PAYLOAD_LENGTH', 'Record contains unexpected trailing bytes', {
        offset: this.offset + this.position,
        extra: this.remaining(),
      });
    }
  }
}

export function validateCrc(buffer, littleEndian, offset) {
  const payload = buffer.subarray(0, -4);
  const reader = new ByteReader(buffer.subarray(-4), littleEndian, offset + payload.length);
  const expected = reader.u32();
  const actual = crc32(payload);
  if (expected !== actual) {
    reject('CRC', 'Capture checksum mismatch', { offset, expected, actual });
  }
}
