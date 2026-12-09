import { DIGEST_PATTERN, reject } from '../capture/layout.mjs';
import { evaluateCase } from '../reconstruction/evaluate.mjs';
import { listCaptureDigests, loadEvidence, MAX_CAPTURE_OBJECTS } from './intake.mjs';
import { putObject, readObject } from './objects.mjs';

const FORMAT = 'relay-evidence-pin/1';
const MAX_PIN_BYTES = 24 * 1024;

function serialize(captures) {
  return Buffer.from(JSON.stringify({ format: FORMAT, captures }) + '\n');
}

function readPin(bytes) {
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    reject('PIN_JSON', 'Evidence pin must be valid JSON');
  }
  if (!value || value.format !== FORMAT || !Array.isArray(value.captures)
      || value.captures.length > MAX_CAPTURE_OBJECTS) {
    reject('PIN_FORMAT', 'Unsupported or oversized evidence pin');
  }

  let previous = '';
  for (const digest of value.captures) {
    if (typeof digest !== 'string' || !DIGEST_PATTERN.test(digest) || digest <= previous) {
      reject('PIN_DIGESTS', 'Evidence pin must reference sorted, unique capture digests');
    }
    previous = digest;
  }
  if (!bytes.equals(serialize(value.captures))) {
    reject('PIN_CANONICAL', 'Evidence pin has unexpected fields or encoding');
  }
  return value.captures;
}

export async function pinCase(casePath) {
  const captures = await listCaptureDigests(casePath);
  if (!captures.length) {
    reject('EMPTY_PIN', 'There is no capture evidence to pin');
  }
  const { findings } = await loadEvidence(casePath, captures);
  if (findings.length) {
    reject('PIN_INTEGRITY', 'Evidence pin requires an intact, unambiguous capture set', {
      findings: findings.length,
    });
  }
  const result = await putObject(casePath, 'pins', serialize(captures));
  return { ...result, captures: captures.length };
}

export async function auditPin(casePath, digest) {
  const bytes = await readObject(casePath, 'pins', digest, MAX_PIN_BYTES);
  const captures = readPin(bytes);
  const { streams, findings } = await loadEvidence(casePath, captures);
  return { pin: digest, ...evaluateCase(streams, findings) };
}
