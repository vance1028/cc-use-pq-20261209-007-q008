import { readObject, listObjects, putObject } from './objects.mjs';
import {
  MAX_ARCHIVE_BYTES, MAX_ARCHIVE_OBJECTS, MAX_BUNDLE_BYTES,
  buildSupplementReceipt, readArchiveManifest, readRetainedBundle,
} from './archive-codec.mjs';

// Read-only index over the immutable archive commit records. The registry is
// derivable from the objects/ directory; nothing here is authoritative state
// beyond the content-addressed archive manifests themselves.

export async function scanArchiveRecords(casePath) {
  const digests = await listObjects(casePath, 'archives', MAX_ARCHIVE_OBJECTS);
  const records = [];
  const byCapture = new Map();
  for (const digest of digests.sort()) {
    let manifest = null;
    let error = null;
    try {
      const bytes = await readObject(casePath, 'archives', digest, MAX_ARCHIVE_BYTES);
      manifest = readArchiveManifest(bytes);
    } catch (cause) {
      error = { code: cause?.code ?? 'ARCHIVE_READ', message: cause?.message ?? 'Could not read archive' };
    }
    records.push({ digest, manifest, error });
    if (manifest) {
      for (const item of manifest.items) {
        // Later sorted archive objects win only for genuinely overlapping
        // runs; the state machine avoids overlapping coverage in normal use.
        byCapture.set(item.capture, { archiveDigest: digest, manifest });
      }
    }
  }
  return { records, byCapture };
}

export async function getArchiveCoverage(casePath, captureDigest) {
  const { byCapture } = await scanArchiveRecords(casePath);
  return byCapture.get(captureDigest) ?? null;
}

// All archived captures observed under one stream identifier, with the archive
// records that own them. Used to classify post-cleanup supplementary deliveries.
export async function findStreamHistory(casePath, streamId) {
  const { records } = await scanArchiveRecords(casePath);
  const archives = [];
  const captures = [];
  for (const record of records) {
    if (!record.manifest) {
      continue;
    }
    const members = record.manifest.items.filter(item => item.stream === streamId);
    if (members.length) {
      archives.push({ archiveDigest: record.digest, members: members.map(item => item.capture) });
      for (const member of members) {
        if (!captures.includes(member.capture)) {
          captures.push(member.capture);
        }
      }
    }
  }
  return archives.length ? { archives, captures } : null;
}

export async function readBundleObject(casePath, bundleDigest) {
  const bytes = await readObject(casePath, 'retained', bundleDigest, MAX_BUNDLE_BYTES);
  return readRetainedBundle(bytes);
}

export async function recordSupplementReceipt(casePath, value) {
  const { bytes } = buildSupplementReceipt(value);
  return putObject(casePath, 'supplements', bytes);
}

// Reconstruct the exact stream shape consumed by evaluateCase from the
// label-free retained projection. u64 values return as decimal strings in the
// bundle, so they are widened back to BigInt before adjudication; run/take
// identity wiring is restored to the same endpoint object graph the engine
// expects (collectWork compares pair.take !== run.take by reference).
export function toRetainedStream(retainedCapture) {
  const endpoints = retainedCapture.endpoints.map(endpoint => ({
    side: endpoint.side,
    sequence: endpoint.sequence,
    stream: retainedCapture.stream,
    ticket: endpoint.ticket,
    offset: endpoint.offset,
    tick: BigInt(endpoint.tick),
    wallNs: endpoint.wallNs === null ? null : BigInt(endpoint.wallNs),
    handle: endpoint.handle,
    artifact: endpoint.artifact ? { ...endpoint.artifact } : null,
  }));
  const takesBySequence = new Map();
  for (const endpoint of endpoints) {
    if (endpoint.side === 'take') {
      takesBySequence.set(endpoint.sequence, endpoint);
    }
  }
  const runs = retainedCapture.runs.map(run => ({
    id: run.id,
    stream: retainedCapture.stream,
    sequence: run.sequence,
    takeSequence: run.takeSequence,
    take: run.takeSequence === 0 ? null : (takesBySequence.get(run.takeSequence) ?? null),
    outcome: run.outcome,
    stoppedAt: run.stoppedAt,
    ambiguous: run.ambiguous,
    sharedTake: run.sharedTake,
    durationTicks: run.durationTicks,
  }));
  return {
    evidence: retainedCapture.capture,
    stream: retainedCapture.stream,
    order: retainedCapture.order,
    version: retainedCapture.version,
    frequency: retainedCapture.frequency,
    recordCount: retainedCapture.recordCount,
    clock: retainedCapture.clock,
    endpoints,
    diagnostics: retainedCapture.diagnostics,
    runs,
    retained: true,
  };
}
