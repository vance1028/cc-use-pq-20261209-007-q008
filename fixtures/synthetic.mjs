import { crc32 } from 'node:zlib';

export const WALL = 18_014_398_509_481_997n;
export const TICK = 9_007_199_254_741_020n;
export const DIGEST = 'ae'.repeat(32);
export const LOCAL_DIGEST = 'cf'.repeat(32);
export const T1 = '71'.repeat(16);
export const T2 = '72'.repeat(16);
export const LEFT = '61'.repeat(16);
export const RIGHT = '62'.repeat(16);
export const THIRD = '63'.repeat(16);

function integers(order) {
  const little = order === 'little';
  return {
    put32(buffer, offset, value) {
      return little ? buffer.writeUInt32LE(value, offset) : buffer.writeUInt32BE(value, offset);
    },
    put64(buffer, offset, value) {
      return little ? buffer.writeBigUInt64LE(value, offset) : buffer.writeBigUInt64BE(value, offset);
    },
  };
}

export function packet(stream, frames, { order = 'little', frequency = 1_000_000_000 } = {}) {
  const { put32, put64 } = integers(order);
  const head = Buffer.alloc(36);
  head.write('CRLY');
  head[4] = 1;
  head[5] = order === 'little' ? 1 : 2;
  head.set(Buffer.from(stream, 'hex'), 8);
  put32(head, 24, frequency);
  put32(head, 28, frames.length);
  put32(head, 32, crc32(head.subarray(0, 32)));
  return Buffer.concat([head, ...frames.map(({ kind, tick, payload }, index) => {
    const body = payload(order);
    const frame = Buffer.alloc(24 + body.length);
    put32(frame, 0, frame.length);
    frame[4] = kind;
    put32(frame, 8, index + 1);
    put64(frame, 12, TICK + BigInt(tick));
    frame.set(body, 20);
    put32(frame, frame.length - 4, crc32(frame.subarray(0, -4)));
    return frame;
  })]);
}

export function sync(tick, wallNs = WALL + BigInt(tick)) {
  return { kind: 1, tick, payload(order) {
    const body = Buffer.alloc(8);
    integers(order).put64(body, 0, wallNs);
    return body;
  } };
}

export function declare(tick, {
  handle = 1, artifact = 0, visibility = 1, digest = DIGEST, label = 'handoff artifact',
} = {}) {
  return { kind: 2, tick, payload(order) {
    const text = Buffer.isBuffer(label) ? label : Buffer.from(label);
    const body = Buffer.alloc(40 + text.length);
    integers(order).put32(body, 0, handle);
    body[4] = artifact;
    body[5] = visibility;
    if (order === 'little') {
      body.writeUInt16LE(text.length, 6);
    } else {
      body.writeUInt16BE(text.length, 6);
    }
    body.set(Buffer.from(digest, 'hex'), 8);
    body.set(text, 40);
    return body;
  } };
}

function endpoint(kind, tick, ticket, handle) {
  return { kind, tick, payload(order) {
    const body = Buffer.alloc(20);
    body.set(Buffer.from(ticket, 'hex'));
    integers(order).put32(body, 16, handle);
    return body;
  } };
}

export const offer = (tick, ticket = T1, handle = 1) => endpoint(3, tick, ticket, handle);
export const take = (tick, ticket = T1, handle = 1) => endpoint(4, tick, ticket, handle);

export function start(tick, run = 7, source = 3) {
  return { kind: 5, tick, payload(order) {
    const body = Buffer.alloc(8);
    const { put32 } = integers(order);
    put32(body, 0, run);
    put32(body, 4, source);
    return body;
  } };
}

export function stop(tick, run = 7, outcome = 0) {
  return { kind: 6, tick, payload(order) {
    const body = Buffer.alloc(5);
    integers(order).put32(body, 0, run);
    body[4] = outcome;
    return body;
  } };
}

export function sender({ shift = 0, ticket = T1, digest = DIGEST, visibility = 1 } = {}) {
  return packet(LEFT, [sync(0, WALL + BigInt(shift)),
    declare(4, { digest, visibility, label: 'sender workbench' }), offer(10, ticket),
    sync(100, WALL + 100n + BigInt(shift))]);
}

export function receiver({ shift = 0, ticket = T1, digest = DIGEST, visibility = 1, outcome = 0 } = {}) {
  return packet(RIGHT, [sync(0, WALL + BigInt(shift)),
    declare(5, { digest, visibility, label: 'recipient private alias' }), take(24, ticket),
    start(26), stop(40, 7, outcome), sync(100, WALL + 100n + BigInt(shift))], { order: 'big' });
}

export function mixedExample() {
  const left = packet(LEFT, [
    sync(0), declare(3, { label: 'local sender alias' }),
    declare(5, { handle: 2, digest: LOCAL_DIGEST, visibility: 0, label: 'private memory label' }),
    offer(10), offer(12, T2, 2), sync(100),
  ]);
  const right = packet(RIGHT, [
    sync(0), declare(4), take(24), start(25), stop(27),
    declare(32, { handle: 8, digest: LOCAL_DIGEST }), take(34, T2, 8),
    start(37, 8, 7), stop(46, 8), sync(100),
  ], { order: 'big' });
  return { left, right };
}
