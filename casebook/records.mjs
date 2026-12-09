import { MAX_CAPTURE_BYTES, reject } from '../capture/layout.mjs';
import { readCapture } from '../capture/read.mjs';
import { readObject } from './objects.mjs';

const MAX_WINDOW = 64;
const POSITIVE_DECIMAL = /^[1-9][0-9]{0,9}$/u;

function sequenceBound(value) {
  if (typeof value !== 'string' || !POSITIVE_DECIMAL.test(value)) {
    reject('RECORD_BOUND', 'Record sequence must be a positive decimal integer');
  }
  return Number(value);
}

function selectRange(count, start, end) {
  const first = sequenceBound(start);
  const last = end === undefined ? first : sequenceBound(end);
  if (last < first || last - first + 1 > MAX_WINDOW) {
    reject('RECORD_RANGE', 'Evidence window must contain one to 64 consecutive records', { first, last });
  }
  if (last > count) {
    reject('RECORD_RANGE', 'Evidence window exceeds the capture record count', { first, last, count });
  }
  return { first, last };
}

export async function inspectRecords(casePath, digest, start, end) {
  const bytes = await readObject(casePath, 'captures', digest, MAX_CAPTURE_BYTES);
  const capture = readCapture(bytes);
  const { first, last } = selectRange(capture.count, start, end);
  const records = [];
  for (let index = first - 1; index < last; index++) {
    const event = capture.events[index];
    const to = capture.events[index + 1]?.offset ?? bytes.length;
    const { offset, tick, ...data } = event;
    const fieldData = data.kind === 'sync' ? { ...data, wallNs: data.wallNs.toString() } : data;
    records.push({
      ...fieldData,
      offset,
      byteLength: to - offset,
      tick: tick.toString(),
      raw: bytes.subarray(offset, to).toString('hex'),
    });
  }
  return {
    evidence: digest,
    stream: capture.stream,
    order: capture.order,
    frequency: capture.frequency,
    first,
    last,
    records,
  };
}
