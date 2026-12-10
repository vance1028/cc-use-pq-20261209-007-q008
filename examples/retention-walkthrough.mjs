import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '../capture/layout.mjs';
import { projectVerdicts } from '../casebook/archive-codec.mjs';
import { mixedExample, receiver, T1, WALL } from '../fixtures/synthetic.mjs';

// End-to-end acceptance for problem 008: verifiable expiry archival.
// It exercises the exact investigator narrative: pin a fixed set, approve a
// retention schedule, archive due bytes (evidence first, removal second),
// re-check the old pin from retained facts, survive a late conflicting
// supplement and a replayed archived delivery, and verify the archive chain.
const entry = fileURLToPath(new URL('../cli/relay.mjs', import.meta.url));
const root = await mkdtemp(join(tmpdir(), 'relay-retention-demo-'));
const caseDir = join(root, 'case');
const execute = (...args) => execFileSync(process.execPath, [entry, ...args], { encoding: 'utf8' });
const call = (...args) => JSON.parse(execute(...args));
const callMaybe = (...args) => spawnSync(process.execPath, [entry, ...args], { encoding: 'utf8' });
const DAY_NS = 86_400_000_000_000n;

try {
  const { left, right } = mixedExample();
  const leftPath = join(root, 'sender.bin');
  const rightPath = join(root, 'receiver.bin');
  await writeFile(leftPath, left);
  await writeFile(rightPath, right);
  const D_LEFT = sha256(left);
  const D_RIGHT = sha256(right);

  // 1. Intake and freeze the evidence set the investigator relies on.
  const intake = call('ingest', caseDir, rightPath, leftPath);
  assert.deepEqual(intake.results.map(row => row.status).sort(), ['stored', 'stored']);
  const checkpoint = call('pin', caseDir);
  const pinnedBefore = call('audit-pin', caseDir, checkpoint.digest);
  assert.equal(pinnedBefore.totals.linked, 2);
  assert.equal(pinnedBefore.totals.verifiedWork, 2);
  const verdictsBefore = projectVerdicts(pinnedBefore);

  // An approved portable handoff summary is sealed before the retention deadline.
  const sealed = call('seal', caseDir);
  const capsulePath = join(root, 'handoff-capsule.json');
  await writeFile(capsulePath, execute('export', caseDir, sealed.digest));
  const capsuleBefore = JSON.parse(execute('verify', capsulePath));
  assert.equal(capsuleBefore.handoffs.length, 1);

  // 2. Register the approved retention plan with an explicit evaluation clock.
  const issuedAtNs = (WALL + 30n * DAY_NS).toString();
  const expiresAtNs = (WALL + 60n * DAY_NS).toString();
  const archiveAtNs = (WALL + 61n * DAY_NS).toString();
  const planPath = join(root, 'retention-plan.json');
  await writeFile(planPath, JSON.stringify({
    approval: 'RET-2027-008 / data-retention-committee (demo approval)',
    issuedAtNs,
    items: [
      { capture: D_LEFT, expiresAtNs },
      { capture: D_RIGHT, expiresAtNs },
    ],
  }, null, 2));
  const plan = call('retention-plan', caseDir, planPath);
  assert.equal(plan.items, 2);

  // 3. Run the due archival: retained evidence is committed before raw removal.
  const archive = call('archive', caseDir, plan.digest, archiveAtNs);
  assert.equal(archive.status, 'archived');
  assert.equal(archive.capturesAfter, 0);
  assert.deepEqual(await readdir(join(caseDir, 'captures')), []);

  // 4. Re-check the OLD pinned set: verdicts stay identical, bytes are marked.
  const pinnedAfter = call('audit-pin', caseDir, checkpoint.digest);
  assert.deepEqual(projectVerdicts(pinnedAfter), verdictsBefore);
  assert.equal(pinnedAfter.availability.length, 2);
  assert.ok(pinnedAfter.availability.every(mark => mark.state === 'archived-raw-removed'));
  assert.ok(pinnedAfter.streams.every(stream => stream.retention?.state === 'raw-removed'));
  const t1 = pinnedAfter.handoffs.find(handoff => handoff.ticket === T1);
  assert.equal(t1.status, 'linked');
  assert.equal(t1.timing.elapsedNs, '14');

  // Raw frame re-examination is explicitly refused with the archive pointer.
  const recordsAttempt = callMaybe('records', caseDir, D_RIGHT, '1', '3');
  assert.equal(recordsAttempt.status, 1);
  assert.equal(JSON.parse(recordsAttempt.stderr).error, 'RAW_ARCHIVED');

  // The archive chain and the pinned verdict attestations verify independently.
  const verification = call('archive-verify', caseDir, archive.archive);
  assert.equal(verification.ok, true);
  assert.equal(verification.complete, true);
  assert.equal(verification.pins[0].consistent, true);

  // The approved handoff summary already exported remains available unchanged.
  const capsuleAgain = execute('export', caseDir, sealed.digest);
  assert.equal(capsuleAgain, (await readFile(capsulePath)).toString());

  // 5. A late conflicting supplement for the same stream arrives after cleanup.
  const latePath = join(root, 'late-conflict.bin');
  const late = receiver({ ticket: T1, digest: 'dd'.repeat(32), label: 'late conflicting alias' });
  await writeFile(latePath, late);
  const lateIntake = call('ingest', caseDir, latePath);
  assert.equal(lateIntake.results[0].status, 'stored');
  assert.equal(lateIntake.archived, 0);

  // Retention auditing classifies it as a post-archive conflict, not a first view.
  const statusAttempt = callMaybe('retention-status', caseDir);
  assert.equal(statusAttempt.status, 1); // persistent conflict finding
  const status = JSON.parse(statusAttempt.stdout);
  assert.equal(status.totals.conflicts, 1);
  assert.equal(status.lateSupplements[0].conflict, true);
  assert.ok(status.lateSupplements[0].contradictions.some(c => c.code === 'declaration-digest-changed'));

  // The old pin history is untouched by the late conflict.
  const pinnedLate = call('audit-pin', caseDir, checkpoint.digest);
  assert.deepEqual(projectVerdicts(pinnedLate), verdictsBefore);
  assert.ok(!JSON.stringify(pinnedLate).includes('dd'.repeat(32)));

  // 6. A re-delivery of the already archived private bytes is suppressed.
  const replayPath = join(root, 'replay-archived.bin');
  await writeFile(replayPath, right);
  const replay = call('ingest', caseDir, replayPath);
  assert.equal(replay.results[0].status, 'archived-replay');
  assert.equal(replay.results[0].archivedBy, archive.archive);
  // The archived digests never return; only the genuinely late supplement
  // object remains in the active capture namespace.
  const activeCaptures = await readdir(join(caseDir, 'captures'));
  assert.deepEqual(activeCaptures.sort(), [lateIntake.results[0].digest]);
  assert.ok(!activeCaptures.includes(D_LEFT));
  assert.ok(!activeCaptures.includes(D_RIGHT));

  // The archive remains fully verifiable after all late arrivals.
  const finalVerification = call('archive-verify', caseDir, archive.archive);
  assert.equal(finalVerification.ok, true);
  assert.equal(finalVerification.pins[0].consistent, true);

  console.log(JSON.stringify({
    scenario: 'problem-008-verifiable-expiry-archive',
    pinnedHandoffs: verdictsBefore.handoffs.map(h => ({
      ticket: h.ticket, status: h.status, shareable: h.shareable, elapsedNs: h.timing?.elapsedNs ?? null,
    })),
    plan: plan.digest,
    archive: archive.archive,
    retained: archive.retained,
    pinReplayConsistent: true,
    lateConflict: status.lateSupplements[0].supplement,
    archivedReplaySuppressed: replay.results[0].digest,
    archiveVerification: 'ok',
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
