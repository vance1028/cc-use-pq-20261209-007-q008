import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mixedExample, T1, T2, LOCAL_DIGEST } from '../fixtures/synthetic.mjs';

const entry = fileURLToPath(new URL('../cli/relay.mjs', import.meta.url));
const root = await mkdtemp(join(tmpdir(), 'relay-demo-'));
const caseDir = join(root, 'case');
const execute = (...args) => execFileSync(process.execPath, [entry, ...args]);
const call = (...args) => JSON.parse(execute(...args));

try {
  const { left, right } = mixedExample();
  const senderPath = join(root, 'sender.bin');
  const receiverPath = join(root, 'receiver.bin');
  await writeFile(senderPath, left);
  await writeFile(receiverPath, right);

  call('ingest', caseDir, receiverPath);
  const checkpoint = call('pin', caseDir);
  const pending = call('inspect', caseDir, T1);
  assert.equal(pending.status, 'missing-offer');
  assert.equal(pending.work[0].assessment, 'unproved-context');

  const early = call('seal', caseDir);
  const earlyPath = join(root, 'early.json');
  await writeFile(earlyPath, execute('export', caseDir, early.digest));
  const received = call('ingest', caseDir, senderPath, receiverPath);
  assert.deepEqual(received.results.map(row => row.status), ['stored', 'present']);

  const live = call('audit', caseDir);
  const pinned = call('audit-pin', caseDir, checkpoint.digest);
  assert.equal(pinned.handoffs[0].status, 'missing-offer');
  assert.equal(live.totals.linked, 2);
  assert.equal(live.totals.verifiedWork, 2);
  assert.equal(call('inspect', caseDir, T2).shareable, false);

  const sealed = call('seal', caseDir);
  const bytes = execute('export', caseDir, sealed.digest);
  const capsulePath = join(root, 'portable.json');
  await writeFile(capsulePath, bytes);
  const inspected = call('verify', capsulePath);
  const difference = call('compare', earlyPath, capsulePath);
  assert.equal(inspected.handoffs.length, 1);
  assert.equal(inspected.handoffs[0].elapsedNs, '14');
  assert.equal(inspected.handoffs[0].completed, true);
  assert.deepEqual(difference.onlyAfter, [inspected.handoffs[0].id]);
  assert.equal(bytes.includes(LOCAL_DIGEST), false);

  console.log(JSON.stringify({
    pinnedPending: pinned.handoffs[0].status,
    localAudit: live.totals,
    recipientCapsule: inspected.capsuleId,
    published: inspected.handoffs,
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
