import { DIGEST_PATTERN, reject } from '../capture/layout.mjs';

export const PIN_FORMAT = 'relay-evidence-pin/1';
export const MAX_PIN_BYTES = 24 * 1024;
export const MAX_PIN_OBJECTS = 1024;
export const MAX_PIN_CAPTURES = 256;

export function serializePin(captures) {
  return Buffer.from(JSON.stringify({ format: PIN_FORMAT, captures }) + '\n');
}

export function readPinBytes(bytes) {
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    reject('PIN_JSON', 'Evidence pin must be valid JSON');
  }
  if (!value || value.format !== PIN_FORMAT || !Array.isArray(value.captures)
      || value.captures.length > MAX_PIN_CAPTURES) {
    reject('PIN_FORMAT', 'Unsupported or oversized evidence pin');
  }

  let previous = '';
  for (const digest of value.captures) {
    if (typeof digest !== 'string' || !DIGEST_PATTERN.test(digest) || digest <= previous) {
      reject('PIN_DIGESTS', 'Evidence pin must reference sorted, unique capture digests');
    }
    previous = digest;
  }
  if (!bytes.equals(serializePin(value.captures))) {
    reject('PIN_CANONICAL', 'Evidence pin has unexpected fields or encoding');
  }
  return value.captures;
}
