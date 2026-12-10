import { MAX_CAPTURE_BYTES, reject } from '../capture/layout.mjs';
import { readCapture } from '../capture/read.mjs';
import { reconstructStream } from '../reconstruction/stream.mjs';
import { evaluateCase } from '../reconstruction/evaluate.mjs';
import { listObjects, putObject, readObject, removeObject } from './objects.mjs';
import { listCaptureDigests, loadEvidence } from './intake.mjs';
import { MAX_PIN_BYTES, MAX_PIN_OBJECTS, readPinBytes } from './pin-codec.mjs';
import {
  ARCHIVE_FORMAT, BUNDLE_FORMAT, MAX_ARCHIVE_BYTES, MAX_ARCHIVE_OBJECTS,
  MAX_PLAN_BYTES, MAX_SUPPLEMENT_BYTES, PLAN_FORMAT,
  buildArchiveManifest, buildRetainedBundle, buildRetentionPlan,
  projectVerdicts, readArchiveManifest, readRetentionPlan, readSupplementReceipt,
  sameVerdicts, verdictDigestOf, verdictDelta, nsString,
} from './archive-codec.mjs';
import {
  findStreamHistory, readBundleObject, scanArchiveRecords, toRetainedStream,
} from './archive-registry.mjs';

function assertDigest(digest, code = 'OBJECT_ID') {
  if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/u.test(digest)) {
    reject(code, 'Expected a lowercase SHA-256 object identifier');
  }
}

function errorView(error) {
  if (error && typeof error.code === 'string') {
    return { code: error.code, message: error.message ?? 'Evidence access failed' };
  }
  return { code: 'UNEXPECTED', message: error?.message ?? 'Unexpected failure' };
}

// --- Approved retention plan registration -----------------------------------

export async function registerRetentionPlan(casePath, input) {
  let value = input;
  if (Buffer.isBuffer(input)) {
    try {
      value = JSON.parse(input.toString('utf8'));
    } catch {
      reject('PLAN_JSON', 'Retention plan must be valid JSON');
    }
  }
  const { plan, bytes } = buildRetentionPlan(value);
  // Approval only binds to bytes currently present and content-verifiable.
  for (const item of plan.items) {
    try {
      await readObject(casePath, 'captures', item.capture, MAX_CAPTURE_BYTES);
    } catch (error) {
      if (error.code === 'ENOENT') {
        reject('PLAN_CAPTURE_MISSING', 'Retention plan references a capture that is not stored', {
          capture: item.capture,
        });
      }
      throw error;
    }
  }
  const stored = await putObject(casePath, 'retention', bytes);
  return {
    ...stored,
    format: PLAN_FORMAT,
    approval: plan.approval,
    issuedAtNs: plan.issuedAtNs,
    items: plan.items.length,
    schedule: plan.items.map(item => ({ capture: item.capture, expiresAtNs: item.expiresAtNs })),
  };
}

// --- Label-free projection of one live capture -------------------------------

function projectRetainedCapture(capture, stream) {
  return {
    capture: stream.evidence,
    stream: capture.stream,
    order: capture.order,
    version: capture.version,
    frequency: capture.frequency,
    recordCount: capture.count,
    clock: stream.clock,
    // Declarations are the provenance of bound artifacts; the human label is
    // intentionally omitted so purge removes sensitive labels as well.
    declarations: capture.events
      .filter(event => event.kind === 'declare')
      .map(event => ({
        handle: event.handle,
        digest: event.digest,
        artifactKind: event.artifactKind,
        visibility: event.visibility,
        declaredAt: event.sequence,
      })),
    endpoints: stream.endpoints.map(endpoint => ({
      side: endpoint.side,
      sequence: endpoint.sequence,
      ticket: endpoint.ticket,
      handle: endpoint.handle,
      offset: endpoint.offset,
      tick: endpoint.tick.toString(),
      wallNs: endpoint.wallNs === null ? null : endpoint.wallNs.toString(),
      artifact: endpoint.artifact ? {
        handle: endpoint.artifact.handle,
        digest: endpoint.artifact.digest,
        artifactKind: endpoint.artifact.artifactKind,
        visibility: endpoint.artifact.visibility,
        declaredAt: endpoint.artifact.declaredAt,
      } : null,
    })),
    runs: stream.runs.map(run => ({
      id: run.id,
      sequence: run.sequence,
      takeSequence: run.takeSequence,
      ambiguous: run.ambiguous,
      sharedTake: run.sharedTake,
      stoppedAt: run.stoppedAt,
      durationTicks: run.durationTicks,
      outcome: run.outcome,
    })),
    diagnostics: stream.diagnostics,
  };
}

// Freeze the label-free verdict projection of every existing pin that references
// a capture in this batch, evaluated while the raw bytes are still available.
async function collectPinAttestations(casePath, captureDigests) {
  const pinDigests = await listObjects(casePath, 'pins', MAX_PIN_OBJECTS);
  const attestations = [];
  for (const pinDigest of pinDigests) {
    const pinBytes = await readObject(casePath, 'pins', pinDigest, MAX_PIN_BYTES);
    const members = readPinBytes(pinBytes);
    if (!members.some(member => captureDigests.includes(member))) {
      continue;
    }
    const { streams, findings } = await loadPinnedEvidence(casePath, members);
    const report = evaluateCase(streams, findings);
    const verdicts = projectVerdicts(report);
    attestations.push({ pin: pinDigest, verdictDigest: verdictDigestOf(verdicts), verdicts });
  }
  return attestations;
}

// --- Archive-aware evidence loading for old fixed pin sets -------------------

export async function loadPinnedEvidence(casePath, digests) {
  const registry = await scanArchiveRecords(casePath);
  const liveDigests = [];
  const archived = new Map();
  const availability = [];

  for (const digest of digests) {
    let rawPresent = true;
    try {
      await readObject(casePath, 'captures', digest, MAX_CAPTURE_BYTES);
    } catch (error) {
      if (error.code === 'ENOENT') {
        rawPresent = false;
      } else {
        // Hash mismatch / unreadable object: preserve the baseline
        // invalid-evidence finding path instead of treating it as archival.
        liveDigests.push(digest);
        continue;
      }
    }
    const coverage = registry.byCapture.get(digest);
    if (!rawPresent && coverage) {
      archived.set(digest, coverage);
    } else if (rawPresent && coverage) {
      // Evidence committed but removal not finished (interruption) or the bytes
      // were restored out of band. The identical immutable bytes still adjudicate.
      availability.push({
        capture: digest,
        state: 'live',
        archive: coverage.archiveDigest,
        retained: coverage.manifest.retained,
        note: 'raw-object-present-alongside-archive',
      });
      liveDigests.push(digest);
    } else {
      liveDigests.push(digest);
    }
  }

  const live = liveDigests.length
    ? await loadEvidence(casePath, liveDigests)
    : { streams: [], findings: [] };

  const retainedStreams = [];
  const findings = [...live.findings];
  for (const [digest, coverage] of archived) {
    try {
      const bundle = await readBundleObject(casePath, coverage.manifest.retained);
      const retainedCapture = bundle.captures.find(member => member.capture === digest);
      if (!retainedCapture) {
        reject('RETAINED_MEMBER', 'Retained bundle does not cover an archived pin member', {
          digest, archive: coverage.archiveDigest,
        });
      }
      retainedStreams.push(toRetainedStream(retainedCapture));
      availability.push({
        capture: digest,
        state: 'archived-raw-removed',
        archive: coverage.archiveDigest,
        retained: coverage.manifest.retained,
        stream: retainedCapture.stream,
        archivedAtNs: coverage.manifest.atNs,
      });
    } catch (error) {
      findings.push({
        code: 'retained-evidence-invalid',
        evidence: digest,
        archive: coverage.archiveDigest,
        error: errorView(error),
      });
    }
  }

  // Match the baseline ordering (streams sorted by stream identifier) so that
  // replayed reports are stable and directly comparable.
  const streams = [...live.streams, ...retainedStreams]
    .sort((left, right) => (left.stream < right.stream ? -1 : left.stream > right.stream ? 1 : 0));
  return { streams, findings, availability };
}

// --- Two-phase, crash-safe expiry archival -----------------------------------

// Phase 1: build and durably install the retained evidence bundle and the
// archive commit manifest. No raw byte is removed in this phase. The manifest
// is the commit point; once it is visible the purge is recoverable.
export async function prepareExpiryArchive(casePath, planDigest, atInput) {
  assertDigest(planDigest, 'PLAN_ID');
  const atNs = nsString(atInput, 'atNs');
  const planBytes = await readObject(casePath, 'retention', planDigest, MAX_PLAN_BYTES);
  const plan = readRetentionPlan(planBytes);
  if (BigInt(atNs) < BigInt(plan.issuedAtNs)) {
    reject('RETENTION_CLOCK', 'Archive instant precedes the approved plan issuance', {
      atNs, issuedAtNs: plan.issuedAtNs,
    });
  }
  const due = plan.items.filter(item => BigInt(item.expiresAtNs) <= BigInt(atNs));
  if (!due.length) {
    return { status: 'nothing-due', reused: false, plan: planDigest, atNs, due: [] };
  }

  const registry = await scanArchiveRecords(casePath);
  const sameRun = registry.records.find(record => record.manifest
    && record.manifest.plan === planDigest
    && record.manifest.atNs === atNs);
  if (sameRun) {
    // Retry after the commit point: verify the evidence chain is intact and
    // let the removal phase converge idempotently.
    await readRetentionPlan(await readObject(casePath, 'retention', sameRun.manifest.plan, MAX_PLAN_BYTES));
    await readBundleObject(casePath, sameRun.manifest.retained);
    return {
      status: 'prepared', reused: true, plan: planDigest, atNs,
      archiveDigest: sameRun.digest, bundleDigest: sameRun.manifest.retained,
      manifest: sameRun.manifest, items: sameRun.manifest.items,
      pins: sameRun.manifest.pins,
    };
  }

  const fresh = [];
  const alreadyCovered = [];
  for (const item of due) {
    const coverage = registry.byCapture.get(item.capture);
    if (coverage) {
      alreadyCovered.push({ item, coverage });
    } else {
      fresh.push(item);
    }
  }
  if (!fresh.length) {
    return {
      status: 'already-archived', reused: false, plan: planDigest, atNs, due,
      alreadyCovered,
      archiveDigests: [...new Set(alreadyCovered.map(entry => entry.coverage.archiveDigest))],
    };
  }

  const retainedCaptures = [];
  const items = [];
  for (const item of fresh) {
    let buffer;
    try {
      buffer = await readObject(casePath, 'captures', item.capture, MAX_CAPTURE_BYTES);
    } catch (error) {
      if (error.code === 'ENOENT') {
        // A due capture vanished without any archive evidence: never delete
        // anything else and surface the gap as a distinct integrity state.
        reject('ARCHIVE_GAP', 'Due capture is absent without verifiable archive evidence', {
          capture: item.capture, plan: planDigest,
        });
      }
      throw error;
    }
    const capture = readCapture(buffer);
    const stream = reconstructStream(capture, item.capture);
    retainedCaptures.push(projectRetainedCapture(capture, stream));
    items.push({
      capture: item.capture,
      stream: capture.stream,
      bytes: buffer.length,
      expiresAtNs: item.expiresAtNs,
    });
  }

  const pinAttestations = await collectPinAttestations(casePath, fresh.map(item => item.capture));
  const bundleBuilt = buildRetainedBundle({
    format: BUNDLE_FORMAT,
    atNs,
    plan: planDigest,
    captures: retainedCaptures,
    pins: pinAttestations.map(attestation => ({
      pin: attestation.pin,
      verdictDigest: attestation.verdictDigest,
      verdicts: attestation.verdicts,
    })),
  });
  const bundleStored = await putObject(casePath, 'retained', bundleBuilt.bytes);

  const manifestBuilt = buildArchiveManifest({
    format: ARCHIVE_FORMAT,
    plan: planDigest,
    atNs,
    retained: bundleStored.digest,
    items,
    pins: pinAttestations.map(attestation => ({
      pin: attestation.pin,
      verdictDigest: attestation.verdictDigest,
    })),
  });
  const archiveStored = await putObject(casePath, 'archives', manifestBuilt.bytes);

  return {
    status: 'prepared', reused: false, plan: planDigest, atNs,
    archiveDigest: archiveStored.digest, archiveStatus: archiveStored.status,
    bundleDigest: bundleStored.digest, bundleStatus: bundleStored.status,
    manifest: manifestBuilt.manifest, items,
    pins: manifestBuilt.manifest.pins,
  };
}

// Phase 2: remove exactly the committed raw capture objects. Safe to repeat.
export async function removeArchivedItems(casePath, prepared) {
  if (prepared.status === 'nothing-due') {
    return { status: 'nothing-due', removed: [] };
  }
  if (prepared.status === 'already-archived') {
    const removed = [];
    for (const entry of prepared.alreadyCovered) {
      const result = await removeObject(casePath, 'captures', entry.item.capture);
      removed.push({ ...result, capture: entry.item.capture, stream: entry.item.stream });
    }
    return { status: 'removal-complete', removed };
  }
  const removed = [];
  for (const item of prepared.items) {
    const result = await removeObject(casePath, 'captures', item.capture);
    removed.push({ ...result, capture: item.capture, stream: item.stream });
  }
  return { status: 'removal-complete', removed };
}

export async function runExpiryArchive(casePath, planDigest, atInput) {
  const atNs = nsString(atInput, 'atNs');
  const capturesBefore = await listCaptureDigests(casePath);
  const prepared = await prepareExpiryArchive(casePath, planDigest, atNs);

  if (prepared.status === 'nothing-due') {
    return {
      status: 'nothing-due', plan: planDigest, atNs, due: 0,
      capturesBefore: capturesBefore.length, capturesAfter: capturesBefore.length,
    };
  }

  const removal = await removeArchivedItems(casePath, prepared);
  const capturesAfter = await listCaptureDigests(casePath);

  const removalByCapture = new Map(removal.removed.map(row => [row.capture, row.status]));
  let status;
  if (prepared.status === 'already-archived') {
    status = 'already-archived';
  } else if (prepared.reused) {
    status = 'resumed';
  } else {
    status = 'archived';
  }
  const receiptItems = prepared.status === 'already-archived'
    ? prepared.alreadyCovered.map(entry => {
      const manifestItem = entry.coverage.manifest.items
        .find(item => item.capture === entry.item.capture);
      return {
        capture: entry.item.capture,
        stream: entry.item.stream,
        bytes: manifestItem?.bytes ?? null,
        expiresAtNs: entry.item.expiresAtNs,
        removal: removalByCapture.get(entry.item.capture) ?? 'n/a',
        archive: entry.coverage.archiveDigest,
      };
    })
    : (prepared.items ?? []).map(item => ({
      capture: item.capture,
      stream: item.stream,
      bytes: item.bytes,
      expiresAtNs: item.expiresAtNs,
      removal: removalByCapture.get(item.capture) ?? 'n/a',
    }));
  return {
    status,
    plan: planDigest,
    atNs,
    archive: prepared.archiveDigest ?? prepared.archiveDigests?.[0] ?? null,
    archives: prepared.archiveDigests ?? null,
    retained: prepared.bundleDigest ?? prepared.manifest?.retained ?? null,
    reused: Boolean(prepared.reused),
    items: receiptItems,
    pins: (prepared.pins ?? []).map(ref => ({ pin: ref.pin, verdictDigest: ref.verdictDigest })),
    capturesBefore: capturesBefore.length,
    capturesAfter: capturesAfter.length,
  };
}

// --- Retention audit: plans, archives, availability, late supplements --------

function compareHistory(history, retainedIndex, activeStream, activeCapture) {
  const contradictions = [];
  const oldDeclarations = new Map();
  const oldBindings = new Map();
  for (const archive of history.archives) {
    for (const captureDigest of archive.members) {
      const retained = retainedIndex.get(captureDigest);
      if (!retained) {
        continue;
      }
      for (const declaration of retained.declarations) {
        oldDeclarations.set(declaration.handle, declaration);
      }
      for (const endpoint of retained.endpoints) {
        oldBindings.set(`${endpoint.side}:${endpoint.ticket}:${endpoint.handle}`,
          endpoint.artifact ? endpoint.artifact.digest : null);
      }
    }
  }
  for (const event of activeCapture.events.filter(item => item.kind === 'declare')) {
    const old = oldDeclarations.get(event.handle);
    if (!old) {
      contradictions.push({ code: 'declaration-new-handle', handle: event.handle });
      continue;
    }
    if (old.digest !== event.digest) {
      contradictions.push({
        code: 'declaration-digest-changed', handle: event.handle,
        before: old.digest, after: event.digest,
      });
    }
    if (old.artifactKind !== event.artifactKind) {
      contradictions.push({
        code: 'declaration-kind-changed', handle: event.handle,
        before: old.artifactKind, after: event.artifactKind,
      });
    }
    if (old.visibility !== event.visibility) {
      contradictions.push({
        code: 'declaration-visibility-changed', handle: event.handle,
        before: old.visibility, after: event.visibility,
      });
    }
  }
  for (const endpoint of activeStream.endpoints) {
    const key = `${endpoint.side}:${endpoint.ticket}:${endpoint.handle}`;
    if (!oldBindings.has(key)) {
      continue;
    }
    const before = oldBindings.get(key);
    const after = endpoint.artifact ? endpoint.artifact.digest : null;
    if (before !== after) {
      contradictions.push({
        code: 'endpoint-artifact-changed', side: endpoint.side, ticket: endpoint.ticket,
        handle: endpoint.handle, before, after,
      });
    }
  }
  return contradictions;
}

export async function auditRetentionCase(casePath) {
  const findings = [];

  const planDigests = await listObjects(casePath, 'retention', MAX_ARCHIVE_OBJECTS);
  const plans = [];
  for (const digest of planDigests.sort()) {
    try {
      const plan = readRetentionPlan(await readObject(casePath, 'retention', digest, MAX_PLAN_BYTES));
      plans.push({ digest, ...plan });
    } catch (error) {
      findings.push({ code: 'retention-plan-invalid', plan: digest, error: errorView(error) });
    }
  }

  const registry = await scanArchiveRecords(casePath);
  const retainedIndex = new Map();
  const archives = [];
  const archivedDigests = new Set();

  for (const record of registry.records) {
    if (record.error) {
      findings.push({ code: 'archive-object-invalid', archive: record.digest, error: record.error });
      continue;
    }
    const manifest = record.manifest;
    const chain = { plan: false, retained: false };
    try {
      readRetentionPlan(await readObject(casePath, 'retention', manifest.plan, MAX_PLAN_BYTES));
      chain.plan = true;
    } catch (error) {
      findings.push({ code: 'archive-chain-broken', archive: record.digest, link: 'plan', error: errorView(error) });
    }
    let bundle = null;
    try {
      bundle = await readBundleObject(casePath, manifest.retained);
      chain.retained = true;
      for (const member of bundle.captures) {
        retainedIndex.set(member.capture, member);
      }
    } catch (error) {
      findings.push({ code: 'archive-chain-broken', archive: record.digest, link: 'retained', error: errorView(error) });
    }

    const items = [];
    for (const item of manifest.items) {
      archivedDigests.add(item.capture);
      let rawState = 'absent';
      try {
        await readObject(casePath, 'captures', item.capture, MAX_CAPTURE_BYTES);
        rawState = 'present';
        findings.push({ code: 'archive-removal-pending', archive: record.digest, capture: item.capture });
      } catch (error) {
        if (error.code !== 'ENOENT') {
          rawState = 'invalid';
          findings.push({ code: 'archive-object-invalid', archive: record.digest, capture: item.capture, error: errorView(error) });
        }
      }
      items.push({ ...item, raw: rawState });
    }
    archives.push({
      digest: record.digest,
      format: ARCHIVE_FORMAT,
      plan: manifest.plan,
      atNs: manifest.atNs,
      retained: manifest.retained,
      chain,
      complete: items.every(item => item.raw === 'absent'),
      items,
      pins: manifest.pins,
    });
  }

  // Active captures are audited exactly as the plain audit sees them.
  const live = await loadEvidence(casePath);
  findings.push(...live.findings);

  const lateSupplements = [];
  for (const stream of live.streams) {
    const history = await findStreamHistory(casePath, stream.stream);
    if (!history) {
      continue;
    }
    const oldDigests = history.captures;
    if (oldDigests.includes(stream.evidence)) {
      findings.push({
        code: 'archived-resurrection',
        stream: stream.stream,
        evidence: stream.evidence,
        archives: history.archives.map(entry => entry.archiveDigest),
      });
      continue;
    }
    let activeCapture = null;
    try {
      activeCapture = readCapture(await readObject(casePath, 'captures', stream.evidence, MAX_CAPTURE_BYTES));
    } catch (error) {
      findings.push({ code: 'late-supplement-unreadable', stream: stream.stream, evidence: stream.evidence, error: errorView(error) });
      continue;
    }
    const contradictions = compareHistory(history, retainedIndex, stream, activeCapture);
    lateSupplements.push({
      stream: stream.stream,
      supplement: stream.evidence,
      archivedCaptures: oldDigests,
      variant: true,
      conflict: contradictions.length > 0,
      contradictions,
    });
    if (contradictions.length) {
      findings.push({
        code: 'late-stream-conflict',
        stream: stream.stream,
        supplement: stream.evidence,
        archived: oldDigests,
        reasons: contradictions.map(item => item.code),
      });
    }
  }

  const receiptDigests = await listObjects(casePath, 'supplements', MAX_ARCHIVE_OBJECTS);
  const supplements = [];
  for (const digest of receiptDigests.sort()) {
    try {
      const bytes = await readObject(casePath, 'supplements', digest, MAX_SUPPLEMENT_BYTES);
      const receipt = readSupplementReceipt(bytes);
      supplements.push({ digest, ...receipt });
    } catch (error) {
      findings.push({ code: 'supplement-object-invalid', supplement: digest, error: errorView(error) });
    }
  }

  // Reconciliation table for every capture the retention regime knows about.
  const referenced = new Map();
  for (const plan of plans) {
    for (const item of plan.items) {
      referenced.set(item.capture, { capture: item.capture, expiresAtNs: item.expiresAtNs, plans: [plan.digest] });
    }
  }
  for (const archive of archives) {
    for (const item of archive.items) {
      const row = referenced.get(item.capture) ?? { capture: item.capture, plans: [] };
      row.archive = archive.digest;
      row.archivedAtNs = archive.atNs;
      if (!row.expiresAtNs) {
        row.expiresAtNs = item.expiresAtNs;
      }
      referenced.set(item.capture, row);
    }
  }
  const availability = [];
  for (const row of referenced.values()) {
    let state;
    try {
      await readObject(casePath, 'captures', row.capture, MAX_CAPTURE_BYTES);
      state = row.archive ? 'present-with-archive' : 'live';
    } catch (error) {
      state = error.code === 'ENOENT' ? (row.archive ? 'archived-raw-removed' : 'missing-unarchived') : 'invalid';
    }
    availability.push({ ...row, state });
  }
  availability.sort((left, right) => (left.capture < right.capture ? -1 : 1));

  return {
    format: 'relay-retention-audit/1',
    totals: {
      plans: plans.length,
      archives: archives.length,
      archivedCaptures: archivedDigests.size,
      lateSupplements: lateSupplements.length,
      conflicts: lateSupplements.filter(item => item.conflict).length,
      supplements: supplements.length,
      findings: findings.length,
    },
    plans,
    archives,
    availability,
    lateSupplements,
    supplements,
    findings,
  };
}

// --- Independent verification of one archive and its pin replay -------------

export async function verifyArchive(casePath, archiveDigest) {
  assertDigest(archiveDigest);
  const archiveBytes = await readObject(casePath, 'archives', archiveDigest, MAX_ARCHIVE_BYTES);
  const manifest = readArchiveManifest(archiveBytes);
  const findings = [];

  let plan = null;
  let bundle = null;
  try {
    plan = readRetentionPlan(await readObject(casePath, 'retention', manifest.plan, MAX_PLAN_BYTES));
  } catch (error) {
    findings.push({ code: 'archive-chain-broken', link: 'plan', error: errorView(error) });
  }
  try {
    bundle = await readBundleObject(casePath, manifest.retained);
  } catch (error) {
    findings.push({ code: 'archive-chain-broken', link: 'retained', error: errorView(error) });
  }

  const items = [];
  for (const item of manifest.items) {
    let state = 'absent';
    try {
      const bytes = await readObject(casePath, 'captures', item.capture, MAX_CAPTURE_BYTES);
      state = 'present';
      findings.push({ code: 'archive-removal-pending', capture: item.capture });
      items.push({ capture: item.capture, stream: item.stream, state, presentBytes: bytes.length });
    } catch (error) {
      if (error.code === 'ENOENT') {
        items.push({ capture: item.capture, stream: item.stream, state: 'absent' });
      } else {
        state = 'invalid';
        findings.push({ code: 'archive-object-invalid', capture: item.capture, error: errorView(error) });
        items.push({ capture: item.capture, stream: item.stream, state });
      }
    }
    if (bundle && !bundle.captures.some(member => member.capture === item.capture)) {
      findings.push({ code: 'retained-member-missing', capture: item.capture });
    }
  }

  const pins = [];
  for (const ref of manifest.pins) {
    let members;
    try {
      const pinBytes = await readObject(casePath, 'pins', ref.pin, MAX_PIN_BYTES);
      members = readPinBytes(pinBytes);
    } catch (error) {
      findings.push({ code: 'pin-unreadable', pin: ref.pin, error: errorView(error) });
      pins.push({ pin: ref.pin, consistent: false });
      continue;
    }
    const { streams, findings: pinFindings } = await loadPinnedEvidence(casePath, members);
    const report = evaluateCase(streams, pinFindings);
    const current = projectVerdicts(report);
    const replayedDigest = verdictDigestOf(current);
    const frozen = bundle?.pins.find(entry => entry.pin === ref.pin)?.verdicts ?? null;
    const checksumMatches = replayedDigest === ref.verdictDigest;
    const frozenMatches = frozen ? sameVerdicts(frozen, current) : false;
    const retainedHealthy = !pinFindings.some(finding => finding.code === 'retained-evidence-invalid');
    const consistent = checksumMatches && frozenMatches && retainedHealthy;
    const entry = {
      pin: ref.pin,
      consistent,
      cleanupVerdictDigest: ref.verdictDigest,
      replayedVerdictDigest: replayedDigest,
      sources: streams.map(stream => ({
        evidence: stream.evidence,
        stream: stream.stream,
        retained: Boolean(stream.retained),
      })),
    };
    if (!consistent) {
      entry.delta = verdictDelta(frozen, current);
      findings.push({ code: 'pin-verdict-drift', pin: ref.pin, checksumMatches, frozenMatches, retainedHealthy });
    }
    pins.push(entry);
  }

  return {
    format: 'relay-archive-verification/1',
    archive: archiveDigest,
    ok: findings.length === 0,
    complete: items.every(item => item.state === 'absent'),
    chain: { plan: Boolean(plan), retained: Boolean(bundle) },
    plan: manifest.plan,
    atNs: manifest.atNs,
    retained: manifest.retained,
    items,
    pins,
    findings,
  };
}
