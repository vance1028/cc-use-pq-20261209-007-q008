import { MAX_CAPTURE_BYTES, TraceError, reject, sha256 } from '../capture/layout.mjs';
import { readCapture } from '../capture/read.mjs';
import { reconstructStream } from '../reconstruction/stream.mjs';
import { listObjects, putObject, readBounded, readObject } from './objects.mjs';
import {
  findStreamHistory, getArchiveCoverage, recordSupplementReceipt,
} from './archive-registry.mjs';

const NAMESPACE = 'captures';
export const MAX_CAPTURE_OBJECTS = 256;
const MAX_CASE_BYTES = 128 * 1024 * 1024;
const MAX_CASE_RECORDS = 250_000;

export async function ingestCapture(casePath, path) {
  const buffer = await readBounded(path, MAX_CAPTURE_BYTES);
  const capture = readCapture(buffer);
  const digest = sha256(buffer);

  // Bytes already purged under a completed approved archive must not be
  // re-activated by a later identical delivery into the active/pinned set.
  // The arrival is recorded as a metadata-only supplement receipt instead.
  const replayCoverage = await getArchiveCoverage(casePath, digest);
  if (replayCoverage) {
    await recordSupplementReceipt(casePath, {
      format: 'relay-supplement-receipt/1',
      capture: digest,
      stream: capture.stream,
      kind: 'archived-replay',
      archive: replayCoverage.archiveDigest,
      archivedCaptures: [digest],
    });
    return {
      digest,
      status: 'archived-replay',
      stream: capture.stream,
      records: capture.count,
      order: capture.order,
      archivedBy: replayCoverage.archiveDigest,
      retained: replayCoverage.manifest.retained,
    };
  }

  const stored = await putObject(casePath, NAMESPACE, buffer);

  // A new valid capture for a stream that has an archived observation is a
  // post-cleanup supplement. Register the relationship; retention auditing
  // classifies whether it contradicts the frozen history.
  const history = await findStreamHistory(casePath, capture.stream);
  if (history) {
    await recordSupplementReceipt(casePath, {
      format: 'relay-supplement-receipt/1',
      capture: stored.digest,
      stream: capture.stream,
      kind: 'late-variant',
      archive: history.archives[0]?.archiveDigest ?? '',
      archivedCaptures: [...history.captures].sort(),
    });
  }
  return {
    ...stored,
    stream: capture.stream,
    records: capture.count,
    order: capture.order,
  };
}

function ingestFailure(error) {
  if (error instanceof TraceError) {
    return { code: error.code, message: error.message, details: error.details };
  }
  if (typeof error.code === 'string') {
    return { code: error.code, message: 'Could not read or store capture' };
  }
  throw error;
}

export async function ingestFiles(casePath, paths) {
  const results = [];
  for (const path of paths) {
    try {
      results.push({ path, ...await ingestCapture(casePath, path) });
    } catch (error) {
      results.push({ path, status: 'rejected', error: ingestFailure(error) });
    }
  }
  return {
    results,
    rejected: results.filter(result => result.status === 'rejected').length,
    archived: results.filter(result => result.status === 'archived-replay').length,
  };
}

function groupCapture(groups, capture, digest) {
  let group = groups.get(capture.stream);
  if (!group) {
    group = { capture, candidates: [] };
    groups.set(capture.stream, group);
  } else {
    // Neither version wins by filename, local time, or ingestion order.
    group.capture = null;
  }
  group.candidates.push(digest);
}

function collectStreams(groups, findings) {
  const streams = [];
  for (const stream of [...groups.keys()].sort()) {
    const { capture, candidates } = groups.get(stream);
    if (capture === null) {
      findings.push({ code: 'stream-variants', stream, evidence: candidates });
    } else {
      streams.push(reconstructStream(capture, candidates[0]));
    }
  }
  return streams;
}

export function listCaptureDigests(casePath) {
  return listObjects(casePath, NAMESPACE, MAX_CAPTURE_OBJECTS);
}

export async function loadEvidence(casePath, selection) {
  const digests = selection ?? await listCaptureDigests(casePath);
  const findings = [];
  const groups = new Map();
  let bytes = 0;
  let records = 0;
  for (const digest of digests) {
    try {
      const buffer = await readObject(casePath, NAMESPACE, digest, MAX_CAPTURE_BYTES);
      bytes += buffer.length;
      if (bytes > MAX_CASE_BYTES) {
        reject('CASE_BYTES', 'Case exceeds the audit byte limit', { maximum: MAX_CASE_BYTES });
      }
      const capture = readCapture(buffer);
      records += capture.count;
      if (records > MAX_CASE_RECORDS) {
        reject('CASE_RECORDS', 'Case exceeds the audit record limit', { maximum: MAX_CASE_RECORDS });
      }
      groupCapture(groups, capture, digest);
    } catch (error) {
      if (error.code === 'CASE_RECORDS' || error.code === 'CASE_BYTES') {
        throw error;
      }
      findings.push({
        code: 'invalid-evidence',
        evidence: digest,
        error: ingestFailure(error),
      });
    }
  }

  return { streams: collectStreams(groups, findings), findings };
}
