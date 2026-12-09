import { TextDecoder } from 'node:util';
import { ARTIFACT_KINDS, DIGEST_PATTERN, U64_MAX, reject, sha256 } from '../capture/layout.mjs';

const FORMAT = 'relay-capsule/1';
const MAX_HANDOFFS = 125_000;
const NANOSECONDS = /^(?:0|[1-9][0-9]{0,19})$/u;
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export const MAX_CAPSULE_BYTES = 32 * 1024 * 1024;

function expectFields(value, fields, where) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    reject('CAPSULE_TYPE', 'Expected an object in ' + where);
  }
  const keys = Object.keys(value);
  if (keys.length !== fields.length || !fields.every(key => Object.hasOwn(value, key))) {
    reject('CAPSULE_FIELDS', 'Unexpected fields in ' + where);
  }
}

function digest(value, where) {
  if (typeof value !== 'string' || !DIGEST_PATTERN.test(value)) {
    reject('CAPSULE_DIGEST', 'Expected a SHA-256 identifier in ' + where);
  }
  return value;
}

function normalizedReceipt(value, index) {
  const where = 'handoff ' + index;
  expectFields(value, ['id', 'artifactSha256', 'kind', 'elapsedNs', 'completed'], where);
  const id = digest(value.id, where);
  const artifactSha256 = digest(value.artifactSha256, where);
  if (!ARTIFACT_KINDS.includes(value.kind)) {
    reject('CAPSULE_KIND', 'Unknown artifact kind in ' + where);
  }
  const elapsedNs = value.elapsedNs;
  if (elapsedNs !== null && (typeof elapsedNs !== 'string' || !NANOSECONDS.test(elapsedNs)
      || BigInt(elapsedNs) > U64_MAX)) {
    reject('CAPSULE_TIME', 'Invalid elapsed time in ' + where);
  }
  if (typeof value.completed !== 'boolean') {
    reject('CAPSULE_COMPLETION', 'Invalid completion flag in ' + where);
  }
  return { id, artifactSha256, kind: value.kind, elapsedNs, completed: value.completed };
}

function normalizedReceipts(values) {
  if (!Array.isArray(values) || values.length > MAX_HANDOFFS) {
    reject('CAPSULE_COUNT', 'Invalid portable handoff count', { maximum: MAX_HANDOFFS });
  }
  let previous = '';
  return values.map((value, index) => {
    const receipt = normalizedReceipt(value, index);
    if (receipt.id <= previous) {
      reject('CAPSULE_ORDER', 'Handoff identifiers must be distinct and sorted', { index });
    }
    previous = receipt.id;
    return receipt;
  });
}

function canonical(value) {
  return Buffer.from(JSON.stringify(value) + '\n');
}

export function buildCapsule(values) {
  const handoffs = normalizedReceipts(values);
  const body = { format: FORMAT, handoffs };
  const manifest = { format: FORMAT, capsuleId: sha256(canonical(body)), handoffs };
  const bytes = canonical(manifest);
  if (bytes.length > MAX_CAPSULE_BYTES) {
    reject('CAPSULE_SIZE', 'Portable evidence exceeds the byte limit');
  }
  return { manifest, bytes };
}

export function readCapsule(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > MAX_CAPSULE_BYTES) {
    reject('CAPSULE_SIZE', 'Invalid capsule bytes or size');
  }
  let value;
  try {
    value = JSON.parse(utf8.decode(bytes));
  } catch {
    reject('CAPSULE_JSON', 'Capsule is not valid UTF-8 JSON');
  }
  expectFields(value, ['format', 'capsuleId', 'handoffs'], 'capsule');
  if (value.format !== FORMAT) {
    reject('CAPSULE_FORMAT', 'Unsupported portable evidence format');
  }
  const provided = digest(value.capsuleId, 'capsule');
  const rebuilt = buildCapsule(value.handoffs);
  if (provided !== rebuilt.manifest.capsuleId) {
    reject('CAPSULE_CHECKSUM', 'Capsule checksum does not match the handoff list');
  }
  if (!bytes.equals(rebuilt.bytes)) {
    reject('CAPSULE_CANONICAL', 'Capsule JSON is not in canonical form');
  }
  return rebuilt.manifest;
}
