import { ARTIFACT_KINDS, DIGEST_PATTERN, U64_MAX, reject, sha256 } from '../capture/layout.mjs';

// Expiry archival adds four local, content-addressed object families:
//   retention/   approved retention plans (what may be purged and when)
//   retained/    label-free facts that keep old pinned adjudications replayable
//   archives/    immutable archive commit records (the archival facts)
//   supplements/ metadata receipts for deliveries arriving after cleanup
export const PLAN_FORMAT = 'relay-retention-plan/1';
export const BUNDLE_FORMAT = 'relay-retained-evidence/1';
export const ARCHIVE_FORMAT = 'relay-archive/1';
export const SUPPLEMENT_FORMAT = 'relay-supplement-receipt/1';
export const VERDICTS_SCHEMA = 'relay-pin-verdicts/1';

export const MAX_PLAN_BYTES = 64 * 1024;
export const MAX_BUNDLE_BYTES = 8 * 1024 * 1024;
export const MAX_ARCHIVE_BYTES = 64 * 1024;
export const MAX_SUPPLEMENT_BYTES = 4 * 1024;
export const MAX_ARCHIVE_OBJECTS = 4096;
export const MAX_SUPPLEMENT_OBJECTS = 4096;
export const MAX_PLAN_ITEMS = 256;
export const MAX_RETAINED_CAPTURES = 256;

const NS_DECIMAL = /^(?:0|[1-9][0-9]{0,19})$/u;
const VISIBILITIES = Object.freeze(['local', 'shareable']);
const ORDERINGS = Object.freeze(['little', 'big']);
const SIDES = Object.freeze(['offer', 'take']);
const SUPPLEMENT_KINDS = Object.freeze(['archived-replay', 'late-variant']);
const OUTCOMES = Object.freeze(['completed', 'failed', 'cancelled']);

export function canonicalBytes(value) {
  return Buffer.from(JSON.stringify(value) + '\n');
}

export function nsString(value, where = 'timestamp') {
  if (typeof value === 'bigint') {
    if (value < 0n || value > U64_MAX) {
      reject('RETENTION_TIME', 'Timestamp is outside the unsigned 64-bit range', { where });
    }
    return value.toString();
  }
  if (typeof value === 'string' && NS_DECIMAL.test(value) && BigInt(value) <= U64_MAX) {
    return value;
  }
  reject('RETENTION_TIME', 'Expected a decimal unsigned 64-bit nanosecond timestamp', { where });
}

function exactKeys(value, fields, where) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    reject('ARCHIVE_TYPE', 'Expected an object in ' + where);
  }
  const keys = Object.keys(value);
  if (keys.length !== fields.length || !fields.every(key => Object.hasOwn(value, key))) {
    reject('ARCHIVE_FIELDS', 'Unexpected fields in ' + where, { expected: fields });
  }
}

function digestValue(value, where, code = 'ARCHIVE_DIGEST') {
  if (typeof value !== 'string' || !DIGEST_PATTERN.test(value)) {
    reject(code, 'Expected a lowercase SHA-256 identifier in ' + where);
  }
  return value;
}

function streamIdValue(value, where) {
  if (typeof value !== 'string' || !/^[0-9a-f]{32}$/u.test(value)) {
    reject('ARCHIVE_STREAM', 'Expected a 16-byte hex stream identifier in ' + where);
  }
  return value;
}

function ticketValue(value, where) {
  if (typeof value !== 'string' || !/^[0-9a-f]{32}$/u.test(value)) {
    reject('ARCHIVE_TICKET', 'Expected a 16-byte hex ticket identifier in ' + where);
  }
  return value;
}

function uint(value, where, { max = Number.MAX_SAFE_INTEGER } = {}) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > max) {
    reject('ARCHIVE_INTEGER', 'Expected a non-negative integer in ' + where);
  }
  return value;
}

function shortText(value, where, maximum) {
  if (typeof value !== 'string') {
    reject('ARCHIVE_TEXT', 'Expected a text reference in ' + where);
  }
  const length = Array.from(value).length;
  if (length < 1 || length > maximum || value.trim() !== value
      || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)) {
    reject('ARCHIVE_TEXT', 'Text reference is empty, too long or contains formatting characters', { where, maximum });
  }
  return value;
}

function sortedUniqueDigests(values, where, limit) {
  if (!Array.isArray(values) || values.length < 1 || values.length > limit) {
    reject('ARCHIVE_LIST', 'Expected a non-empty digest list in ' + where, { limit });
  }
  const normalized = values.map((value, index) => digestValue(value, where + '[' + index + ']'));
  let previous = '';
  for (const digest of normalized) {
    if (digest <= previous) {
      reject('ARCHIVE_ORDER', 'Digests must be sorted and unique in ' + where);
    }
    previous = digest;
  }
  return normalized;
}

// --- Approved retention plan -------------------------------------------------

export function buildRetentionPlan(input) {
  exactKeys(input, ['approval', 'issuedAtNs', 'items'], 'retention plan');
  const approval = shortText(input.approval, 'plan.approval', 200);
  const issuedAtNs = nsString(input.issuedAtNs, 'plan.issuedAtNs');
  if (!Array.isArray(input.items) || input.items.length < 1 || input.items.length > MAX_PLAN_ITEMS) {
    reject('PLAN_ITEMS', 'Retention plan must list one to ' + MAX_PLAN_ITEMS + ' captures');
  }
  const items = input.items.map((raw, index) => {
    exactKeys(raw, ['capture', 'expiresAtNs'], 'plan.items[' + index + ']');
    const capture = digestValue(raw.capture, 'plan.items[' + index + '].capture', 'PLAN_DIGEST');
    const expiresAtNs = nsString(raw.expiresAtNs, 'plan.items[' + index + '].expiresAtNs');
    if (BigInt(expiresAtNs) < BigInt(issuedAtNs)) {
      reject('PLAN_TIME', 'An expiry instant must not precede plan issuance', { capture });
    }
    return { capture, expiresAtNs };
  });
  items.sort((left, right) => (left.capture < right.capture ? -1 : left.capture > right.capture ? 1 : 0));
  for (let index = 1; index < items.length; index++) {
    if (items[index].capture === items[index - 1].capture) {
      reject('PLAN_DUPLICATE', 'Retention plan lists the same capture twice', { capture: items[index].capture });
    }
  }
  const plan = { format: PLAN_FORMAT, approval, issuedAtNs, items };
  const bytes = canonicalBytes(plan);
  if (bytes.length > MAX_PLAN_BYTES) {
    reject('PLAN_SIZE', 'Retention plan exceeds the byte limit');
  }
  return { plan, bytes };
}

export function readRetentionPlan(bytes) {
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    reject('PLAN_JSON', 'Retention plan must be valid JSON');
  }
  if (!value || value.format !== PLAN_FORMAT) {
    reject('PLAN_FORMAT', 'Unsupported retention plan format');
  }
  const { format, ...fields } = value;
  const { plan, bytes: canonical } = buildRetentionPlan(fields);
  if (!bytes.equals(canonical)) {
    reject('PLAN_CANONICAL', 'Retention plan has non-canonical encoding');
  }
  return plan;
}

// --- Label-free retained evidence bundle -------------------------------------

function normalizeRetainedArtifact(raw, where) {
  if (raw === null) {
    return null;
  }
  exactKeys(raw, ['handle', 'digest', 'artifactKind', 'visibility', 'declaredAt'], where);
  if (!ARTIFACT_KINDS.includes(raw.artifactKind)) {
    reject('BUNDLE_KIND', 'Unknown artifact kind in ' + where);
  }
  if (!VISIBILITIES.includes(raw.visibility)) {
    reject('BUNDLE_VISIBILITY', 'Unknown visibility in ' + where);
  }
  return {
    handle: uint(raw.handle, where + '.handle'),
    digest: digestValue(raw.digest, where + '.digest'),
    artifactKind: raw.artifactKind,
    visibility: raw.visibility,
    declaredAt: uint(raw.declaredAt, where + '.declaredAt'),
  };
}

function normalizeRetainedEndpoint(raw, where) {
  exactKeys(raw, ['side', 'sequence', 'ticket', 'handle', 'offset', 'tick', 'wallNs', 'artifact'], where);
  if (!SIDES.includes(raw.side)) {
    reject('BUNDLE_SIDE', 'Unknown endpoint side in ' + where);
  }
  const wallNs = raw.wallNs === null ? null : nsString(raw.wallNs, where + '.wallNs');
  return {
    side: raw.side,
    sequence: uint(raw.sequence, where + '.sequence'),
    ticket: ticketValue(raw.ticket, where + '.ticket'),
    handle: uint(raw.handle, where + '.handle'),
    offset: uint(raw.offset, where + '.offset'),
    tick: nsString(raw.tick, where + '.tick'),
    wallNs,
    artifact: normalizeRetainedArtifact(raw.artifact, where + '.artifact'),
  };
}

function normalizeRetainedRun(raw, where) {
  exactKeys(raw, ['id', 'sequence', 'takeSequence', 'ambiguous', 'sharedTake', 'stoppedAt', 'durationTicks', 'outcome'], where);
  if (typeof raw.ambiguous !== 'boolean' || typeof raw.sharedTake !== 'boolean') {
    reject('BUNDLE_RUN', 'Run flags must be booleans in ' + where);
  }
  if (raw.stoppedAt !== null) {
    uint(raw.stoppedAt, where + '.stoppedAt');
  }
  if (raw.durationTicks !== null && (typeof raw.durationTicks !== 'string' || !/^(?:0|[1-9][0-9]{0,19})$/u.test(raw.durationTicks))) {
    reject('BUNDLE_TIME', 'Invalid run duration in ' + where);
  }
  if (raw.outcome !== null && !OUTCOMES.includes(raw.outcome)) {
    reject('BUNDLE_OUTCOME', 'Unknown work outcome in ' + where);
  }
  return {
    id: uint(raw.id, where + '.id'),
    sequence: uint(raw.sequence, where + '.sequence'),
    takeSequence: uint(raw.takeSequence, where + '.takeSequence'),
    ambiguous: raw.ambiguous,
    sharedTake: raw.sharedTake,
    stoppedAt: raw.stoppedAt,
    durationTicks: raw.durationTicks,
    outcome: raw.outcome,
  };
}

function normalizeDiagnostic(raw, where) {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw) || typeof raw.code !== 'string') {
    reject('BUNDLE_DIAGNOSTIC', 'Malformed diagnostic in ' + where);
  }
  // Diagnostics carry only sequence numbers and identifier values; no labels.
  return { ...raw };
}

function normalizeVerdictEndpoint(raw, where) {
  exactKeys(raw, ['stream', 'sequence', 'offset', 'tick', 'wallNs', 'handle', 'artifact'], where);
  return {
    stream: streamIdValue(raw.stream, where + '.stream'),
    sequence: uint(raw.sequence, where + '.sequence'),
    offset: uint(raw.offset, where + '.offset'),
    tick: nsString(raw.tick, where + '.tick'),
    wallNs: raw.wallNs === null ? null : nsString(raw.wallNs, where + '.wallNs'),
    handle: uint(raw.handle, where + '.handle'),
    artifact: normalizeRetainedArtifact(raw.artifact, where + '.artifact'),
  };
}

function normalizeVerdictHandoff(raw, index) {
  const where = 'verdicts.handoffs[' + index + ']';
  exactKeys(raw, ['ticket', 'status', 'shareable', 'timing', 'offers', 'takes'], where);
  if (typeof raw.status !== 'string' || typeof raw.shareable !== 'boolean') {
    reject('VERDICT_TYPE', 'Invalid handoff verdict in ' + where);
  }
  if (!Array.isArray(raw.offers) || !Array.isArray(raw.takes)) {
    reject('VERDICT_TYPE', 'Verdict endpoints must be arrays in ' + where);
  }
  return {
    ticket: ticketValue(raw.ticket, where + '.ticket'),
    status: raw.status,
    shareable: raw.shareable,
    timing: raw.timing === null ? null : { ...raw.timing },
    offers: raw.offers.map((endpoint, i) => normalizeVerdictEndpoint(endpoint, where + '.offers[' + i + ']')),
    takes: raw.takes.map((endpoint, i) => normalizeVerdictEndpoint(endpoint, where + '.takes[' + i + ']')),
  };
}

function normalizeVerdictWork(raw, index) {
  const where = 'verdicts.work[' + index + ']';
  exactKeys(raw, ['stream', 'id', 'startedAt', 'stoppedAt', 'durationTicks', 'outcome', 'assessment', 'takeSequence', 'ticket'], where);
  return {
    stream: streamIdValue(raw.stream, where + '.stream'),
    id: uint(raw.id, where + '.id'),
    startedAt: uint(raw.startedAt, where + '.startedAt'),
    stoppedAt: raw.stoppedAt === null ? null : uint(raw.stoppedAt, where + '.stoppedAt'),
    durationTicks: raw.durationTicks === null ? null : nsString(raw.durationTicks, where + '.durationTicks'),
    outcome: typeof raw.outcome === 'string' ? raw.outcome : 'open',
    assessment: typeof raw.assessment === 'string' ? raw.assessment : 'unproved-context',
    takeSequence: raw.takeSequence === null ? null : uint(raw.takeSequence, where + '.takeSequence'),
    ticket: raw.ticket === null ? null : ticketValue(raw.ticket, where + '.ticket'),
  };
}

function normalizeVerdicts(value) {
  exactKeys(value, ['schema', 'totals', 'handoffs', 'work', 'cycle'], 'pin verdicts');
  if (value.schema !== VERDICTS_SCHEMA) {
    reject('VERDICT_FORMAT', 'Unsupported verdict projection schema');
  }
  if (!value.totals || typeof value.totals !== 'object') {
    reject('VERDICT_TYPE', 'Verdict totals missing');
  }
  if (!Array.isArray(value.handoffs) || !Array.isArray(value.work)) {
    reject('VERDICT_TYPE', 'Verdict lists missing');
  }
  return {
    schema: VERDICTS_SCHEMA,
    totals: { ...value.totals },
    handoffs: value.handoffs.map(normalizeVerdictHandoff),
    work: value.work.map(normalizeVerdictWork),
    cycle: value.cycle ?? null,
  };
}

function normalizeRetainedCapture(raw, index) {
  const where = 'bundle.captures[' + index + ']';
  exactKeys(raw, [
    'capture', 'stream', 'order', 'version', 'frequency', 'recordCount', 'clock',
    'declarations', 'endpoints', 'runs', 'diagnostics',
  ], where);
  if (!ORDERINGS.includes(raw.order) || raw.version !== 1) {
    reject('BUNDLE_HEADER', 'Unsupported retained capture header in ' + where);
  }
  uint(raw.frequency, where + '.frequency', { max: 1_000_000_000 });
  uint(raw.recordCount, where + '.recordCount', { max: 100_000 });
  if (!raw.clock || typeof raw.clock !== 'object') {
    reject('BUNDLE_CLOCK', 'Clock summary missing in ' + where);
  }
  if (!Array.isArray(raw.declarations) || !Array.isArray(raw.endpoints)
      || !Array.isArray(raw.runs) || !Array.isArray(raw.diagnostics)) {
    reject('BUNDLE_LISTS', 'Retained capture lists must be arrays in ' + where);
  }
  return {
    capture: digestValue(raw.capture, where + '.capture'),
    stream: streamIdValue(raw.stream, where + '.stream'),
    order: raw.order,
    version: raw.version,
    frequency: raw.frequency,
    recordCount: raw.recordCount,
    clock: { ...raw.clock },
    declarations: raw.declarations.map((declaration, i) => normalizeRetainedArtifact(declaration, where + '.declarations[' + i + ']')),
    endpoints: raw.endpoints.map((endpoint, i) => normalizeRetainedEndpoint(endpoint, where + '.endpoints[' + i + ']')),
    runs: raw.runs.map((run, i) => normalizeRetainedRun(run, where + '.runs[' + i + ']')),
    diagnostics: raw.diagnostics.map((diagnostic, i) => normalizeDiagnostic(diagnostic, where + '.diagnostics[' + i + ']')),
  };
}

export function buildRetainedBundle(input) {
  exactKeys(input, ['format', 'atNs', 'plan', 'captures', 'pins'], 'retained evidence bundle');
  if (input.format !== BUNDLE_FORMAT) {
    reject('BUNDLE_FORMAT', 'Unsupported retained evidence bundle format');
  }
  const atNs = nsString(input.atNs, 'bundle.atNs');
  const plan = digestValue(input.plan, 'bundle.plan', 'BUNDLE_PLAN');
  if (!Array.isArray(input.captures) || input.captures.length < 1 || input.captures.length > MAX_RETAINED_CAPTURES) {
    reject('BUNDLE_CAPTURES', 'Bundle must retain one to ' + MAX_RETAINED_CAPTURES + ' captures');
  }
  const captures = input.captures.map(normalizeRetainedCapture);
  const captureDigests = captures.map(capture => capture.capture).sort();
  for (let index = 1; index < captureDigests.length; index++) {
    if (captureDigests[index] === captureDigests[index - 1]) {
      reject('BUNDLE_DUPLICATE', 'Bundle retains the same capture twice');
    }
  }
  if (!Array.isArray(input.pins)) {
    reject('BUNDLE_PINS', 'Bundle pin attestations must be an array');
  }
  const pins = input.pins.map((raw, index) => {
    exactKeys(raw, ['pin', 'verdictDigest', 'verdicts'], 'bundle.pins[' + index + ']');
    const pin = digestValue(raw.pin, 'bundle.pins[' + index + '].pin');
    const verdictDigest = digestValue(raw.verdictDigest, 'bundle.pins[' + index + '].verdictDigest', 'BUNDLE_VERDICT_DIGEST');
    const verdicts = normalizeVerdicts(raw.verdicts);
    if (verdictDigest !== verdictDigestOf(verdicts)) {
      reject('BUNDLE_VERDICT_CHECKSUM', 'Stored verdict projection does not match its digest', { pin });
    }
    return { pin, verdictDigest, verdicts };
  }).sort((left, right) => (left.pin < right.pin ? -1 : left.pin > right.pin ? 1 : 0));

  const bundle = { format: BUNDLE_FORMAT, atNs, plan, captures, pins };
  const bytes = canonicalBytes(bundle);
  if (bytes.length > MAX_BUNDLE_BYTES) {
    reject('BUNDLE_SIZE', 'Retained evidence bundle exceeds the byte limit');
  }
  return { bundle, bytes };
}

export function readRetainedBundle(bytes) {
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    reject('BUNDLE_JSON', 'Retained evidence bundle must be valid JSON');
  }
  const { bundle, bytes: canonical } = buildRetainedBundle(value);
  if (!bytes.equals(canonical)) {
    reject('BUNDLE_CANONICAL', 'Retained evidence bundle has non-canonical encoding');
  }
  return bundle;
}

// --- Archive commit record (archival fact) -----------------------------------

export function buildArchiveManifest(input) {
  exactKeys(input, ['format', 'plan', 'atNs', 'retained', 'items', 'pins'], 'archive manifest');
  if (input.format !== ARCHIVE_FORMAT) {
    reject('ARCHIVE_FORMAT', 'Unsupported archive manifest format');
  }
  const plan = digestValue(input.plan, 'archive.plan', 'ARCHIVE_PLAN');
  const atNs = nsString(input.atNs, 'archive.atNs');
  const retained = digestValue(input.retained, 'archive.retained', 'ARCHIVE_RETAINED');
  if (!Array.isArray(input.items) || input.items.length < 1 || input.items.length > MAX_PLAN_ITEMS) {
    reject('ARCHIVE_ITEMS', 'Archive must list one to ' + MAX_PLAN_ITEMS + ' purged captures');
  }
  const items = input.items.map((raw, index) => {
    exactKeys(raw, ['capture', 'stream', 'bytes', 'expiresAtNs'], 'archive.items[' + index + ']');
    return {
      capture: digestValue(raw.capture, 'archive.items[' + index + '].capture', 'ARCHIVE_CAPTURE'),
      stream: streamIdValue(raw.stream, 'archive.items[' + index + '].stream'),
      bytes: uint(raw.bytes, 'archive.items[' + index + '].bytes', { max: 16 * 1024 * 1024 }),
      expiresAtNs: nsString(raw.expiresAtNs, 'archive.items[' + index + '].expiresAtNs'),
    };
  });
  items.sort((left, right) => (left.capture < right.capture ? -1 : left.capture > right.capture ? 1 : 0));
  for (let index = 1; index < items.length; index++) {
    if (items[index].capture === items[index - 1].capture) {
      reject('ARCHIVE_DUPLICATE', 'Archive lists the same capture twice');
    }
  }
  if (!Array.isArray(input.pins)) {
    reject('ARCHIVE_PINS', 'Archive pin references must be an array');
  }
  const pins = input.pins.map((raw, index) => {
    exactKeys(raw, ['pin', 'verdictDigest'], 'archive.pins[' + index + ']');
    return {
      pin: digestValue(raw.pin, 'archive.pins[' + index + '].pin'),
      verdictDigest: digestValue(raw.verdictDigest, 'archive.pins[' + index + '].verdictDigest', 'ARCHIVE_VERDICT'),
    };
  }).sort((left, right) => (left.pin < right.pin ? -1 : left.pin > right.pin ? 1 : 0));

  const manifest = { format: ARCHIVE_FORMAT, plan, atNs, retained, items, pins };
  const bytes = canonicalBytes(manifest);
  if (bytes.length > MAX_ARCHIVE_BYTES) {
    reject('ARCHIVE_SIZE', 'Archive manifest exceeds the byte limit');
  }
  return { manifest, bytes };
}

export function readArchiveManifest(bytes) {
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    reject('ARCHIVE_JSON', 'Archive manifest must be valid JSON');
  }
  const { manifest, bytes: canonical } = buildArchiveManifest(value);
  if (!bytes.equals(canonical)) {
    reject('ARCHIVE_CANONICAL', 'Archive manifest has non-canonical encoding');
  }
  return manifest;
}

// --- Late supplement receipt -------------------------------------------------

export function buildSupplementReceipt(input) {
  exactKeys(input, ['format', 'capture', 'stream', 'kind', 'archive', 'archivedCaptures'], 'supplement receipt');
  if (input.format !== SUPPLEMENT_FORMAT) {
    reject('SUPPLEMENT_FORMAT', 'Unsupported supplement receipt format');
  }
  const capture = digestValue(input.capture, 'supplement.capture', 'SUPPLEMENT_CAPTURE');
  const stream = streamIdValue(input.stream, 'supplement.stream');
  if (!SUPPLEMENT_KINDS.includes(input.kind)) {
    reject('SUPPLEMENT_KIND', 'Unknown supplement kind');
  }
  const archive = digestValue(input.archive, 'supplement.archive', 'SUPPLEMENT_ARCHIVE');
  const archivedCaptures = sortedUniqueDigests(input.archivedCaptures, 'supplement.archivedCaptures', MAX_PLAN_ITEMS);
  const receipt = { format: SUPPLEMENT_FORMAT, capture, stream, kind: input.kind, archive, archivedCaptures };
  const bytes = canonicalBytes(receipt);
  if (bytes.length > MAX_SUPPLEMENT_BYTES) {
    reject('SUPPLEMENT_SIZE', 'Supplement receipt exceeds the byte limit');
  }
  return { receipt, bytes };
}

export function readSupplementReceipt(bytes) {
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    reject('SUPPLEMENT_JSON', 'Supplement receipt must be valid JSON');
  }
  const { receipt, bytes: canonical } = buildSupplementReceipt(value);
  if (!bytes.equals(canonical)) {
    reject('SUPPLEMENT_CANONICAL', 'Supplement receipt has non-canonical encoding');
  }
  return receipt;
}

// --- Label-free adjudication projection used for replay attestation -----------

function projectEndpoint(endpoint) {
  return {
    stream: endpoint.stream,
    sequence: endpoint.sequence,
    offset: endpoint.offset,
    tick: typeof endpoint.tick === 'bigint' ? endpoint.tick.toString() : endpoint.tick,
    wallNs: endpoint.wallNs === null || endpoint.wallNs === undefined
      ? null
      : (typeof endpoint.wallNs === 'bigint' ? endpoint.wallNs.toString() : endpoint.wallNs),
    handle: endpoint.handle,
    // The local label is deliberately not projected: expiry removes labels and
    // only digest/category/visibility provenance may survive.
    artifact: endpoint.artifact ? {
      handle: endpoint.artifact.handle,
      digest: endpoint.artifact.digest,
      artifactKind: endpoint.artifact.artifactKind,
      visibility: endpoint.artifact.visibility,
      declaredAt: endpoint.artifact.declaredAt,
    } : null,
  };
}

export function projectVerdicts(report) {
  return {
    schema: VERDICTS_SCHEMA,
    totals: { ...report.totals },
    handoffs: report.handoffs.map(handoff => ({
      ticket: handoff.ticket,
      status: handoff.status,
      shareable: handoff.shareable,
      timing: handoff.timing ?? null,
      offers: handoff.offers.map(projectEndpoint),
      takes: handoff.takes.map(projectEndpoint),
    })),
    work: report.work.map(run => ({
      stream: run.stream,
      id: run.id,
      startedAt: run.startedAt,
      stoppedAt: run.stoppedAt ?? null,
      durationTicks: run.durationTicks ?? null,
      outcome: run.outcome ?? 'open',
      assessment: run.assessment,
      takeSequence: run.takeSequence ?? null,
      ticket: run.ticket ?? null,
    })),
    cycle: report.cycle ?? null,
  };
}

export function verdictDigestOf(projection) {
  return sha256(canonicalBytes(projection));
}

export function sameVerdicts(left, right) {
  return canonicalBytes(normalizeVerdicts(left)).equals(canonicalBytes(normalizeVerdicts(right)));
}

// Compact, human-checkable description of a verdict drift between the
// cleanup-time attestation and a replay against retained evidence.
export function verdictDelta(stored, current) {
  const storedHandoffs = new Map((stored?.handoffs ?? []).map(handoff => [handoff.ticket, handoff]));
  const handoffs = [];
  for (const currentHandoff of current.handoffs) {
    const before = storedHandoffs.get(currentHandoff.ticket);
    const beforeView = before ? {
      status: before.status,
      shareable: before.shareable,
      timing: before.timing,
    } : null;
    const afterView = {
      status: currentHandoff.status,
      shareable: currentHandoff.shareable,
      timing: currentHandoff.timing,
    };
    if (!before || JSON.stringify(beforeView) !== JSON.stringify(afterView)) {
      handoffs.push({ ticket: currentHandoff.ticket, before: beforeView, after: afterView });
    }
  }
  const storedWork = new Map((stored?.work ?? []).map(run => [`${run.stream}:${run.id}`, run]));
  const work = [];
  for (const currentRun of current.work) {
    const key = `${currentRun.stream}:${currentRun.id}`;
    const before = storedWork.get(key);
    if (!before || before.assessment !== currentRun.assessment || before.outcome !== currentRun.outcome) {
      work.push({
        stream: currentRun.stream, id: currentRun.id,
        before: before ? { assessment: before.assessment, outcome: before.outcome } : null,
        after: { assessment: currentRun.assessment, outcome: currentRun.outcome },
      });
    }
  }
  return { handoffs, work };
}
