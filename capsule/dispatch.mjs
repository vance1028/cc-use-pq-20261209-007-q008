import { reject, sha256 } from '../capture/layout.mjs';
import { readBounded, putObject, readObject } from '../casebook/objects.mjs';
import { assertObjectId, auditCase } from '../casebook/report.mjs';
import { buildCapsule, MAX_CAPSULE_BYTES, readCapsule } from './codec.mjs';

const NAMESPACE = 'capsules';

function projectHandoffs(report) {
  const finished = new Set();
  for (const run of report.work) {
    if (run.assessment === 'verified-context' && run.outcome === 'completed') {
      finished.add(run.ticket);
    }
  }
  const publicHandoffs = [];
  for (const handoff of report.handoffs) {
    if (handoff.status !== 'linked' || !handoff.shareable) {
      continue;
    }
    const artifact = handoff.offers[0].artifact;
    const id = sha256('relay-handoff/1:' + handoff.ticket + ':' + artifact.digest);
    publicHandoffs.push({
      id,
      artifactSha256: artifact.digest,
      kind: artifact.artifactKind,
      elapsedNs: handoff.timing.elapsedNs,
      completed: finished.has(handoff.ticket),
    });
  }
  return publicHandoffs.sort((left, right) => left.id.localeCompare(right.id));
}

export async function sealCase(casePath) {
  const report = await auditCase(casePath);
  if (report.findings.length) {
    reject('CASE_INTEGRITY', 'Resolve stored evidence findings before sealing', { findings: report.findings.length });
  }
  if (!report.streams.length) {
    reject('EMPTY_CASE', 'There is no capture evidence to seal');
  }
  const { manifest, bytes } = buildCapsule(projectHandoffs(report));
  const object = await putObject(casePath, NAMESPACE, bytes);
  return { ...object, capsuleId: manifest.capsuleId, handoffs: manifest.handoffs.length };
}

export async function exportCapsule(casePath, digest) {
  assertObjectId(digest);
  const bytes = await readObject(casePath, NAMESPACE, digest, MAX_CAPSULE_BYTES);
  readCapsule(bytes);
  return bytes;
}

export async function verifyFile(path) {
  const bytes = await readBounded(path, MAX_CAPSULE_BYTES);
  return readCapsule(bytes);
}
