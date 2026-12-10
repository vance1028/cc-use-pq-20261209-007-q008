import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { sha256 } from '../capture/layout.mjs';
import { ingestFiles } from '../casebook/intake.mjs';
import { auditPin, pinCase } from '../casebook/pins.mjs';
import { auditCase } from '../casebook/report.mjs';
import { inspectRecords } from '../casebook/records.mjs';
import { exportCapsule, sealCase, verifyFile } from '../capsule/dispatch.mjs';
import {
  auditRetentionCase, prepareExpiryArchive, registerRetentionPlan,
  runExpiryArchive, verifyArchive,
} from '../casebook/archive.mjs';
import { buildRetentionPlan, projectVerdicts } from '../casebook/archive-codec.mjs';
import {
  DIGEST, LOCAL_DIGEST, LEFT, RIGHT, THIRD, T1, T2, WALL,
  declare, mixedExample, offer, packet, receiver, take,
} from '../fixtures/synthetic.mjs';

const ENTRY = fileURLToPath(new URL('../cli/relay.mjs', import.meta.url));
const DAY_NS = 86_400_000_000_000n;
const LABELS = ['private memory label', 'local sender alias', 'recipient private alias'];

async function scratch(t) {
  const root = await mkdtemp(join(tmpdir(), 'relay-retention-'));
  t.after(() => rm(root, { force: true, recursive: true }));
  return {
    root,
    path: join(root, 'case'),
    async file(name, data) {
      const path = join(root, name);
      await writeFile(path, data);
      return path;
    },
  };
}

function cli(...values) {
  const result = spawnSync(process.execPath, [ENTRY, ...values], { encoding: 'utf8' });
  if (result.error) {
    throw result.error;
  }
  return result;
}

function cliJson(...values) {
  const result = cli(...values);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

function schedule(overrides = {}) {
  return {
    approval: 'RET-2027-008 approved retention batch',
    issuedAtNs: (WALL + 30n * DAY_NS).toString(),
    expiresAtNs: (WALL + 60n * DAY_NS).toString(),
    atNs: (WALL + 61n * DAY_NS).toString(),
    ...overrides,
  };
}

function planValue(seed, times, digests = [seed.D_LEFT, seed.D_RIGHT]) {
  return {
    approval: times.approval,
    issuedAtNs: times.issuedAtNs,
    items: digests.map(capture => ({ capture, expiresAtNs: times.expiresAtNs })),
  };
}

async function seedMixed(ctx) {
  const { left, right } = mixedExample();
  const leftPath = await ctx.file('left.bin', left);
  const rightPath = await ctx.file('right.bin', right);
  const ingest = await ingestFiles(ctx.path, [leftPath, rightPath]);
  assert.equal(ingest.rejected, 0);
  const pin = await pinCase(ctx.path);
  return {
    left, right, leftPath, rightPath,
    D_LEFT: sha256(left),
    D_RIGHT: sha256(right),
    pin,
  };
}

async function registerPlanCli(ctx, seed, times, digests) {
  const value = planValue(seed, times, digests);
  const planPath = await ctx.file('plan.json', JSON.stringify(value, null, 2));
  return cliJson('retention-plan', ctx.path, planPath);
}

async function registerPlanModule(ctx, seed, times, digests) {
  const value = planValue(seed, times, digests);
  return registerRetentionPlan(ctx.path, Buffer.from(JSON.stringify(value)));
}

async function listFiles(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...await listFiles(path));
    } else {
      files.push(path);
    }
  }
  return files;
}

test('retention plan is strict, canonical, idempotent and bound to live captures', async t => {
  const ctx = await scratch(t);
  const seed = await seedMixed(ctx);
  const times = schedule();
  // Deliberately unsorted input: the builder normalizes to sorted canonical form.
  const unsorted = {
    approval: times.approval,
    issuedAtNs: times.issuedAtNs,
    items: [
      { capture: seed.D_RIGHT, expiresAtNs: times.expiresAtNs },
      { capture: seed.D_LEFT, expiresAtNs: times.expiresAtNs },
    ],
  };
  const built = buildRetentionPlan(unsorted);
  assert.deepEqual(built.plan.items.map(item => item.capture), [seed.D_LEFT, seed.D_RIGHT].sort());
  const expectedDigest = sha256(built.bytes);

  const first = await registerRetentionPlan(ctx.path, Buffer.from(JSON.stringify(unsorted)));
  assert.equal(first.digest, expectedDigest);
  assert.equal(first.status, 'stored');
  assert.equal(first.items, 2);
  const second = await registerRetentionPlan(ctx.path, Buffer.from(JSON.stringify(unsorted)));
  assert.equal(second.digest, expectedDigest);
  assert.equal(second.status, 'present');

  // A pretty-printed operator plan file is accepted and stored canonically.
  const viaCli = await registerPlanCli(ctx, seed, times);
  assert.equal(viaCli.digest, expectedDigest);
  assert.equal(viaCli.status, 'present');

  await assert.rejects(
    registerRetentionPlan(ctx.path, Buffer.from(JSON.stringify({
      approval: 'ghost', issuedAtNs: '0',
      items: [{ capture: 'a'.repeat(64), expiresAtNs: '1' }],
    }))),
    { code: 'PLAN_CAPTURE_MISSING' },
  );
  await assert.rejects(
    registerRetentionPlan(ctx.path, Buffer.from(JSON.stringify({
      approval: 'bad time', issuedAtNs: '0',
      items: [{ capture: seed.D_LEFT, expiresAtNs: 'yesterday' }],
    }))),
    { code: 'RETENTION_TIME' },
  );
  await assert.rejects(
    registerRetentionPlan(ctx.path, Buffer.from('{not json')),
    { code: 'PLAN_JSON' },
  );
  await assert.rejects(
    registerRetentionPlan(ctx.path, Buffer.from(JSON.stringify({
      approval: 'backdated', issuedAtNs: '100',
      items: [{ capture: seed.D_LEFT, expiresAtNs: '50' }],
    }))),
    { code: 'PLAN_TIME' },
  );
});

test('expiry archive purges raw frames and labels while old pin verdicts replay identically', async t => {
  const ctx = await scratch(t);
  const seed = await seedMixed(ctx);
  const times = schedule();
  const beforePin = await auditPin(ctx.path, seed.pin.digest);
  const beforeVerdicts = projectVerdicts(beforePin);

  // An approved handoff summary (capsule) exists before cleanup and must survive.
  const sealed = await sealCase(ctx.path);
  const capsuleBefore = await exportCapsule(ctx.path, sealed.digest);

  const plan = await registerPlanCli(ctx, seed, times);
  const archiveResult = cliJson('archive', ctx.path, plan.digest, times.atNs);
  assert.equal(archiveResult.status, 'archived');
  assert.equal(archiveResult.plan, plan.digest);
  assert.equal(archiveResult.items.length, 2);
  assert.deepEqual(
    archiveResult.items.map(item => [item.capture, item.removal])
      .sort((left, right) => (left[0] < right[0] ? -1 : 1)),
    [[seed.D_LEFT, 'removed'], [seed.D_RIGHT, 'removed']]
      .sort((left, right) => (left[0] < right[0] ? -1 : 1)),
  );
  assert.equal(archiveResult.capturesBefore, 2);
  assert.equal(archiveResult.capturesAfter, 0);
  assert.match(archiveResult.archive, /^[0-9a-f]{64}$/u);
  assert.match(archiveResult.retained, /^[0-9a-f]{64}$/u);

  // The raw objects are gone from the active capture namespace.
  assert.deepEqual(await readdir(join(ctx.path, 'captures')), []);

  // No raw frame bytes and no local sensitive label survive anywhere in the case.
  const caseFiles = await listFiles(ctx.path);
  const contents = await Promise.all(caseFiles.map(path => readFile(path)));
  for (const label of LABELS) {
    assert.ok(!contents.some(buf => buf.includes(Buffer.from(label))), 'label leaked: ' + label);
  }
  for (const raw of [seed.left, seed.right]) {
    assert.ok(!contents.some(buf => buf.includes(raw)), 'raw capture bytes survived');
  }

  // The retained bundle keeps adjudication provenance (digests/categories) but not labels.
  const bundleBytes = await readFile(join(ctx.path, 'retained', archiveResult.retained));
  assert.ok(bundleBytes.includes(LOCAL_DIGEST));
  assert.ok(bundleBytes.includes(DIGEST));
  for (const label of LABELS) {
    assert.ok(!bundleBytes.includes(Buffer.from(label)));
  }

  // Re-checking the OLD fixed pin through the CLI yields the same adjudications.
  const pinCli = cli('audit-pin', ctx.path, seed.pin.digest);
  assert.equal(pinCli.status, 0, pinCli.stderr);
  const afterPin = JSON.parse(pinCli.stdout);
  assert.deepEqual(projectVerdicts(afterPin), beforeVerdicts);

  const t1 = afterPin.handoffs.find(item => item.ticket === T1);
  const t2 = afterPin.handoffs.find(item => item.ticket === T2);
  assert.equal(t1.status, 'linked');
  assert.equal(t1.shareable, true);
  assert.equal(t1.timing.elapsedNs, '14');
  assert.equal(t2.status, 'linked');
  assert.equal(t2.shareable, false);
  assert.equal(t2.timing.elapsedNs, '22');
  assert.deepEqual(
    afterPin.work.map(run => [run.ticket, run.assessment, run.outcome]).sort(),
    [[T1, 'verified-context', 'completed'], [T2, 'verified-context', 'completed']],
  );

  // Every archived pin member is explicitly marked as raw-removed with chain pointers.
  assert.equal(afterPin.availability.length, 2);
  for (const mark of afterPin.availability) {
    assert.equal(mark.state, 'archived-raw-removed');
    assert.equal(mark.archive, archiveResult.archive);
    assert.equal(mark.retained, archiveResult.retained);
    assert.equal(mark.archivedAtNs, times.atNs);
  }
  assert.deepEqual(
    afterPin.streams.map(stream => [stream.stream, stream.retention?.state ?? null]).sort(),
    [[LEFT, 'raw-removed'], [RIGHT, 'raw-removed']],
  );

  // Independent verification replays the frozen pin attestations.
  const verifyCli = cli('archive-verify', ctx.path, archiveResult.archive);
  assert.equal(verifyCli.status, 0, verifyCli.stderr);
  const verification = JSON.parse(verifyCli.stdout);
  assert.equal(verification.ok, true);
  assert.equal(verification.complete, true);
  assert.equal(verification.chain.plan, true);
  assert.equal(verification.chain.retained, true);
  assert.equal(verification.pins.length, 1);
  assert.equal(verification.pins[0].pin, seed.pin.digest);
  assert.equal(verification.pins[0].consistent, true);
  assert.deepEqual(verification.pins[0].sources.map(source => source.retained), [true, true]);

  // Re-examining raw records of an archived digest is an explicit, distinct error.
  const recordsCli = cli('records', ctx.path, seed.D_RIGHT, '1', '3');
  assert.equal(recordsCli.status, 1);
  const recordsError = JSON.parse(recordsCli.stderr);
  assert.equal(recordsError.error, 'RAW_ARCHIVED');
  assert.equal(recordsError.archive, archiveResult.archive);
  assert.equal(recordsError.retained, archiveResult.retained);

  // The pre-cleanup approved capsule remains portable and byte-identical.
  const capsuleAfter = await exportCapsule(ctx.path, sealed.digest);
  assert.ok(capsuleAfter.equals(capsuleBefore));
  const capsulePath = await ctx.file('portable.json', capsuleAfter);
  const portable = await verifyFile(capsulePath);
  assert.equal(portable.handoffs.length, 1);
  assert.equal(portable.handoffs[0].completed, true);

  // The retention reconciliation view is clean and complete.
  const status = await auditRetentionCase(ctx.path);
  assert.deepEqual(status.totals, {
    plans: 1, archives: 1, archivedCaptures: 2, lateSupplements: 0,
    conflicts: 0, supplements: 0, findings: 0,
  });
  assert.deepEqual(status.availability.map(row => row.state).sort(),
    ['archived-raw-removed', 'archived-raw-removed']);
});

test('partial expiry mixes retained and live streams and keeps the pin verdict', async t => {
  const ctx = await scratch(t);
  const seed = await seedMixed(ctx);
  const times = schedule();
  const beforeVerdicts = projectVerdicts(await auditPin(ctx.path, seed.pin.digest));

  const plan = await registerPlanModule(ctx, seed, times, [seed.D_LEFT]);
  const arc = await runExpiryArchive(ctx.path, plan.digest, times.atNs);
  assert.equal(arc.status, 'archived');
  assert.equal(arc.items.length, 1);
  assert.equal(arc.items[0].capture, seed.D_LEFT);
  assert.equal(arc.capturesAfter, 1);
  assert.deepEqual(await readdir(join(ctx.path, 'captures')), [seed.D_RIGHT]);

  const afterPin = await auditPin(ctx.path, seed.pin.digest);
  assert.deepEqual(projectVerdicts(afterPin), beforeVerdicts);
  assert.equal(afterPin.availability.length, 1);
  assert.equal(afterPin.availability[0].capture, seed.D_LEFT);
  assert.equal(afterPin.availability[0].state, 'archived-raw-removed');
  const leftStream = afterPin.streams.find(stream => stream.stream === LEFT);
  const rightStream = afterPin.streams.find(stream => stream.stream === RIGHT);
  assert.equal(leftStream.retention.state, 'raw-removed');
  assert.equal(Object.hasOwn(rightStream, 'retention'), false);

  const verification = await verifyArchive(ctx.path, arc.archive);
  assert.equal(verification.ok, true);
  assert.equal(verification.pins[0].consistent, true);
  const sources = Object.fromEntries(verification.pins[0].sources.map(source => [source.evidence, source.retained]));
  assert.equal(sources[seed.D_LEFT], true);
  assert.equal(sources[seed.D_RIGHT], false);

  // The surviving raw capture is still fully inspectable.
  const window = await inspectRecords(ctx.path, seed.D_RIGHT, '1', '2');
  assert.equal(window.stream, RIGHT);
  await assert.rejects(inspectRecords(ctx.path, seed.D_LEFT, '1'), { code: 'RAW_ARCHIVED' });
});

test('cleanup interrupted after commit converges on retry and stays consistent under query overlap', async t => {
  const ctx = await scratch(t);
  const seed = await seedMixed(ctx);
  const times = schedule();
  const beforeVerdicts = projectVerdicts(await auditPin(ctx.path, seed.pin.digest));
  const plan = await registerPlanModule(ctx, seed, times);

  // Crash window: retention evidence committed, no removal performed yet.
  const prepared = await prepareExpiryArchive(ctx.path, plan.digest, times.atNs);
  assert.equal(prepared.status, 'prepared');
  assert.equal(prepared.reused, false);
  assert.ok(await readFile(join(ctx.path, 'archives', prepared.archiveDigest)));
  assert.ok(await readFile(join(ctx.path, 'retained', prepared.bundleDigest)));
  assert.equal((await readdir(join(ctx.path, 'captures'))).length, 2);

  // Simulate a crash mid-removal: one raw object already gone.
  await rm(join(ctx.path, 'captures', seed.D_LEFT));

  // Investigation queries overlap the retry; every re-check must stay valid.
  const auditJobs = Array.from({ length: 12 }, () => auditPin(ctx.path, seed.pin.digest));
  const resume = await runExpiryArchive(ctx.path, plan.digest, times.atNs);
  const audits = await Promise.all(auditJobs);
  for (const report of audits) {
    assert.deepEqual(projectVerdicts(report), beforeVerdicts);
  }
  assert.equal(resume.status, 'resumed');
  const removalState = Object.fromEntries(resume.items.map(item => [item.capture, item.removal]));
  assert.equal(removalState[seed.D_LEFT], 'absent');
  assert.equal(removalState[seed.D_RIGHT], 'removed');
  assert.deepEqual(await readdir(join(ctx.path, 'captures')), []);

  // A further retry is a no-op convergence rather than an error.
  const again = await runExpiryArchive(ctx.path, plan.digest, times.atNs);
  assert.equal(again.status, 'resumed');
  assert.ok(again.items.every(item => item.removal === 'absent'));

  const verification = await verifyArchive(ctx.path, again.archive);
  assert.equal(verification.ok, true);
  assert.equal(verification.complete, true);
  assert.equal(verification.pins[0].consistent, true);

  const finalPin = await auditPin(ctx.path, seed.pin.digest);
  assert.deepEqual(projectVerdicts(finalPin), beforeVerdicts);
});

test('crash after writing the bundle but before the commit manifest is safely retried', async t => {
  const ctx = await scratch(t);
  const seed = await seedMixed(ctx);
  const times = schedule();
  const beforeVerdicts = projectVerdicts(await auditPin(ctx.path, seed.pin.digest));
  const plan = await registerPlanModule(ctx, seed, times);

  const prepared = await prepareExpiryArchive(ctx.path, plan.digest, times.atNs);
  // The commit manifest is lost (crash before/at its visibility), leaving the
  // durable retained bundle as an orphan object.
  await rm(join(ctx.path, 'archives', prepared.archiveDigest));
  assert.equal((await readdir(join(ctx.path, 'captures'))).length, 2);

  const arc = await runExpiryArchive(ctx.path, plan.digest, times.atNs);
  assert.equal(arc.status, 'archived');
  assert.equal(arc.archive, prepared.archiveDigest);
  assert.equal(arc.retained, prepared.bundleDigest);
  assert.deepEqual(await readdir(join(ctx.path, 'captures')), []);
  const afterPin = await auditPin(ctx.path, seed.pin.digest);
  assert.deepEqual(projectVerdicts(afterPin), beforeVerdicts);
  assert.equal((await verifyArchive(ctx.path, arc.archive)).ok, true);
});

test('missing-without-archive and damaged retention evidence are distinct anomalies', async t => {
  // Ordinary removal without any archive keeps the baseline ENOENT finding.
  const gapCtx = await scratch(t);
  const right = receiver();
  const rightPath = await gapCtx.file('receiver.bin', right);
  await ingestFiles(gapCtx.path, [rightPath]);
  const gapPin = await pinCase(gapCtx.path);
  const D_RIGHT = sha256(right);
  await rm(join(gapCtx.path, 'captures', D_RIGHT));
  const gapPinReport = await auditPin(gapCtx.path, gapPin.digest);
  assert.equal(gapPinReport.findings[0].code, 'invalid-evidence');
  assert.equal(gapPinReport.findings[0].evidence, D_RIGHT);
  assert.equal(gapPinReport.findings[0].error.code, 'ENOENT');
  await assert.rejects(inspectRecords(gapCtx.path, D_RIGHT, '1'), { code: 'ENOENT' });

  // A completed archive whose retained bundle is damaged is a chain failure,
  // never silently treated as clean or as ordinary corruption.
  const damageCtx = await scratch(t);
  const seed = await seedMixed(damageCtx);
  const times = schedule();
  const plan = await registerPlanModule(damageCtx, seed, times);
  const arc = await runExpiryArchive(damageCtx.path, plan.digest, times.atNs);
  await rm(join(damageCtx.path, 'retained', arc.retained));

  const verification = await verifyArchive(damageCtx.path, arc.archive);
  assert.equal(verification.ok, false);
  assert.ok(verification.findings.some(finding =>
    finding.code === 'archive-chain-broken' && finding.link === 'retained'));
  assert.equal(verification.pins[0].consistent, false);

  const damagedPin = await auditPin(damageCtx.path, seed.pin.digest);
  assert.ok(damagedPin.findings.some(finding => finding.code === 'retained-evidence-invalid'));

  const status = await auditRetentionCase(damageCtx.path);
  assert.ok(status.findings.some(finding => finding.code === 'archive-chain-broken'));

  const cliVerify = cli('archive-verify', damageCtx.path, arc.archive);
  assert.equal(cliVerify.status, 1);
  assert.equal(JSON.parse(cliVerify.stdout).ok, false);
});

test('a late conflicting supplement is classified against history and cannot rewrite the old pin', async t => {
  const ctx = await scratch(t);
  const seed = await seedMixed(ctx);
  const times = schedule();
  const beforeVerdicts = projectVerdicts(await auditPin(ctx.path, seed.pin.digest));
  const plan = await registerPlanModule(ctx, seed, times);
  const arc = await runExpiryArchive(ctx.path, plan.digest, times.atNs);
  assert.equal(arc.status, 'archived');

  // Post-cleanup supplementary delivery on the same stream, with a changed
  // artifact binding that contradicts the archived observation.
  const late = receiver({ ticket: T1, digest: 'dd'.repeat(32), label: 'late conflicting alias' });
  const latePath = await ctx.file('late-right.bin', late);
  const intake = await ingestFiles(ctx.path, [latePath]);
  assert.equal(intake.rejected, 0);
  assert.equal(intake.archived, 0);
  assert.equal(intake.results[0].status, 'stored');
  const D_LATE = intake.results[0].digest;
  assert.notEqual(D_LATE, seed.D_RIGHT);

  const status = await auditRetentionCase(ctx.path);
  assert.equal(status.totals.lateSupplements, 1);
  assert.equal(status.totals.conflicts, 1);
  const supplement = status.lateSupplements[0];
  assert.equal(supplement.stream, RIGHT);
  assert.equal(supplement.supplement, D_LATE);
  assert.deepEqual(supplement.archivedCaptures, [seed.D_RIGHT]);
  assert.equal(supplement.conflict, true);
  assert.ok(supplement.contradictions.some(item => item.code === 'declaration-digest-changed'
    && item.before === DIGEST && item.after === 'dd'.repeat(32)));
  assert.ok(supplement.contradictions.some(item => item.code === 'endpoint-artifact-changed'
    && item.ticket === T1));
  assert.ok(status.findings.some(finding => finding.code === 'late-stream-conflict'));
  assert.ok(status.supplements.some(receipt => receipt.kind === 'late-variant' && receipt.capture === D_LATE));

  // The CLI status reports the conflict as a persistent evidence anomaly (exit 1)
  // while still printing the full report.
  const statusCli = cli('retention-status', ctx.path);
  assert.equal(statusCli.status, 1);
  assert.equal(JSON.parse(statusCli.stdout).totals.conflicts, 1);

  // The old pinned set keeps its frozen, archive-supported adjudication and
  // never observes the late digest.
  const pinnedAfter = await auditPin(ctx.path, seed.pin.digest);
  assert.deepEqual(projectVerdicts(pinnedAfter), beforeVerdicts);
  const t1 = pinnedAfter.handoffs.find(item => item.ticket === T1);
  assert.equal(t1.takes[0].artifact.digest, DIGEST);
  assert.ok(!JSON.stringify(pinnedAfter).includes('dd'.repeat(32)));
  assert.equal(pinnedAfter.findings.length, 0);

  // The live audit honestly sees only the newly delivered bytes as the current set.
  const live = await auditCase(ctx.path);
  assert.equal(live.streams.length, 1);
  assert.equal(live.streams[0].evidence, D_LATE);
  assert.equal(live.handoffs.find(item => item.ticket === T1).status, 'missing-offer');
});

test('identical re-delivery of archived bytes is suppressed and receipted, never re-entering the pin set', async t => {
  const ctx = await scratch(t);
  const seed = await seedMixed(ctx);
  const times = schedule();
  const plan = await registerPlanCli(ctx, seed, times);
  const arc = cliJson('archive', ctx.path, plan.digest, times.atNs);

  const replayRight = await ctx.file('replay-right.bin', seed.right);
  const replayLeft = await ctx.file('replay-left.bin', seed.left);
  const intake = await ingestFiles(ctx.path, [replayRight, replayLeft]);
  assert.equal(intake.rejected, 0);
  assert.equal(intake.archived, 2);
  assert.deepEqual(intake.results.map(result => result.status).sort(),
    ['archived-replay', 'archived-replay']);
  for (const row of intake.results) {
    assert.equal(row.archivedBy, arc.archive);
    assert.equal(row.retained, arc.retained);
  }

  // Nothing was re-stored in the active capture namespace.
  assert.deepEqual(await readdir(join(ctx.path, 'captures')), []);
  // Two metadata-only receipts record the blocked re-deliveries.
  assert.equal((await readdir(join(ctx.path, 'supplements'))).length, 2);

  const status = await auditRetentionCase(ctx.path);
  assert.equal(status.supplements.length, 2);
  assert.ok(status.supplements.every(receipt => receipt.kind === 'archived-replay'));
  assert.deepEqual(status.findings, []);

  // The CLI ingestion path gives the same policy receipt and stays successful.
  const cliIngest = cli('ingest', ctx.path, replayRight);
  assert.equal(cliIngest.status, 0);
  const cliResult = JSON.parse(cliIngest.stdout);
  assert.equal(cliResult.results[0].status, 'archived-replay');
  assert.equal(cliResult.archived, 1);

  const pinCli = cli('audit-pin', ctx.path, seed.pin.digest);
  assert.equal(pinCli.status, 0);
  const pinned = JSON.parse(pinCli.stdout);
  assert.equal(pinned.availability.length, 2);
  assert.ok(pinned.availability.every(mark => mark.state === 'archived-raw-removed'));
});

test('causal-cycle adjudications remain consistent when all cycle witnesses are archived', async t => {
  const ctx = await scratch(t);
  const leftCycle = packet(LEFT, [declare(1), take(2, T2), offer(3)]);
  const rightCycle = packet(RIGHT, [declare(1), take(2), offer(3, T2)]);
  const third = packet(THIRD, [declare(1)]);
  const aPath = await ctx.file('a.trace', leftCycle);
  const bPath = await ctx.file('b.trace', rightCycle);
  const cPath = await ctx.file('c.trace', third);
  await ingestFiles(ctx.path, [bPath, cPath, aPath]);
  const pin = await pinCase(ctx.path);
  const before = projectVerdicts(await auditPin(ctx.path, pin.digest));
  assert.deepEqual(before.handoffs.map(h => [h.ticket, h.status]).sort(), [
    [T1, 'causal-cycle'], [T2, 'causal-cycle'],
  ]);

  const times = {
    approval: 'cycle archive', issuedAtNs: '0', expiresAtNs: '1000', atNs: '2000',
  };
  const digests = [sha256(leftCycle), sha256(rightCycle), sha256(third)];
  const planInput = planValue({}, times, digests);
  const plan = await registerRetentionPlan(ctx.path, Buffer.from(JSON.stringify(planInput)));
  const arc = await runExpiryArchive(ctx.path, plan.digest, times.atNs);
  assert.equal(arc.status, 'archived');

  const after = projectVerdicts(await auditPin(ctx.path, pin.digest));
  assert.deepEqual(after, before);
  const verification = await verifyArchive(ctx.path, arc.archive);
  assert.equal(verification.ok, true);
  assert.equal(verification.pins[0].consistent, true);
});

test('staggered expiry archives batches in two runs and both archive chains stay verifiable', async t => {
  const ctx = await scratch(t);
  const seed = await seedMixed(ctx);
  const beforeVerdicts = projectVerdicts(await auditPin(ctx.path, seed.pin.digest));

  const issuedAtNs = (WALL + 30n * DAY_NS).toString();
  const leftExpiry = (WALL + 40n * DAY_NS).toString(); // LEFT offers expire first
  const rightExpiry = (WALL + 60n * DAY_NS).toString();
  const firstAt = (WALL + 41n * DAY_NS).toString();
  const secondAt = (WALL + 61n * DAY_NS).toString();
  const planValueInput = {
    approval: 'staggered retention',
    issuedAtNs,
    items: [
      { capture: seed.D_LEFT, expiresAtNs: leftExpiry },
      { capture: seed.D_RIGHT, expiresAtNs: rightExpiry },
    ],
  };
  const plan = await registerRetentionPlan(ctx.path, Buffer.from(JSON.stringify(planValueInput)));

  const first = await runExpiryArchive(ctx.path, plan.digest, firstAt);
  assert.equal(first.status, 'archived');
  assert.deepEqual(first.items.map(item => item.capture), [seed.D_LEFT]);
  assert.equal(first.capturesAfter, 1);
  assert.deepEqual(await readdir(join(ctx.path, 'captures')), [seed.D_RIGHT]);
  assert.deepEqual(projectVerdicts(await auditPin(ctx.path, seed.pin.digest)), beforeVerdicts);
  const verifyFirst = await verifyArchive(ctx.path, first.archive);
  assert.equal(verifyFirst.ok, true);
  assert.equal(verifyFirst.pins[0].consistent, true);

  // Second evaluation instant: the later batch becomes due under the same plan.
  const second = await runExpiryArchive(ctx.path, plan.digest, secondAt);
  assert.equal(second.status, 'archived');
  assert.deepEqual(second.items.map(item => item.capture), [seed.D_RIGHT]);
  assert.notEqual(second.archive, first.archive);
  assert.equal(second.capturesAfter, 0);
  assert.deepEqual(await readdir(join(ctx.path, 'captures')), []);

  // The old pin now replays from two distinct retained bundles/archives.
  const finalPin = await auditPin(ctx.path, seed.pin.digest);
  assert.deepEqual(projectVerdicts(finalPin), beforeVerdicts);
  assert.equal(finalPin.availability.length, 2);
  const archivesByCapture = Object.fromEntries(
    finalPin.availability.map(mark => [mark.capture, mark.archive]),
  );
  assert.equal(archivesByCapture[seed.D_LEFT], first.archive);
  assert.equal(archivesByCapture[seed.D_RIGHT], second.archive);

  // Both archival facts independently verify and attest the same pin verdict.
  const verifySecond = await verifyArchive(ctx.path, second.archive);
  assert.equal(verifySecond.ok, true);
  assert.equal(verifySecond.pins[0].consistent, true);
  const verifyFirstAgain = await verifyArchive(ctx.path, first.archive);
  assert.equal(verifyFirstAgain.ok, true);
  assert.equal(verifyFirstAgain.pins[0].consistent, true);

  const status = await auditRetentionCase(ctx.path);
  assert.equal(status.totals.archives, 2);
  assert.equal(status.totals.archivedCaptures, 2);
  assert.deepEqual(status.findings, []);

  // A further evaluation instant with nothing new due reports already-archived
  // and still reconciles every covered object.
  const thirdAt = (WALL + 90n * DAY_NS).toString();
  const repeat = await runExpiryArchive(ctx.path, plan.digest, thirdAt);
  assert.equal(repeat.status, 'already-archived');
  assert.equal(repeat.items.length, 2);
  assert.ok(repeat.items.every(item => item.removal === 'absent'));
  assert.equal(repeat.capturesAfter, 0);
});

test('CLI documents the retention workflow and enforces argument usage', async t => {
  const ctx = await scratch(t);
  const help = cli('help');
  assert.equal(help.status, 0);
  for (const term of [
    'retention-plan <case-directory> <plan-file>',
    'archive <case-directory> <plan-object-digest> <at-ns>',
    'retention-status <case-directory>',
    'archive-verify <case-directory> <archive-object-digest>',
  ]) {
    assert.ok(help.stdout.includes(term), 'help missing: ' + term);
  }
  const missing = cli('archive', ctx.path);
  assert.equal(missing.status, 2);
  assert.equal(JSON.parse(missing.stderr).error, 'USAGE');
  const unknown = cli('frobnicate', ctx.path);
  assert.equal(unknown.status, 2);
  assert.equal(JSON.parse(unknown.stderr).error, 'USAGE');
});
