import { reject } from '../capture/layout.mjs';
import { putObject, readObject } from './objects.mjs';
import { evaluateCase } from '../reconstruction/evaluate.mjs';
import { listCaptureDigests, loadEvidence } from './intake.mjs';
import { MAX_PIN_BYTES, readPinBytes, serializePin } from './pin-codec.mjs';
import { loadPinnedEvidence } from './archive.mjs';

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
  const result = await putObject(casePath, 'pins', serializePin(captures));
  return { ...result, captures: captures.length };
}

export async function auditPin(casePath, digest) {
  const bytes = await readObject(casePath, 'pins', digest, MAX_PIN_BYTES);
  const captures = readPinBytes(bytes);
  const { streams, findings, availability } = await loadPinnedEvidence(casePath, captures);
  const report = evaluateCase(streams, findings);
  // Mark streams whose raw frames were purged under an approved archive. The
  // adjudication above was rebuilt from label-free retained facts instead.
  for (const stream of report.streams) {
    const mark = availability.find(entry => entry.capture === stream.evidence
      && entry.state === 'archived-raw-removed');
    if (mark) {
      stream.retention = {
        state: 'raw-removed',
        archive: mark.archive,
        retained: mark.retained,
        archivedAtNs: mark.archivedAtNs,
      };
    }
  }
  const result = { pin: digest, ...report };
  if (availability.length) {
    result.availability = availability;
  }
  return result;
}
