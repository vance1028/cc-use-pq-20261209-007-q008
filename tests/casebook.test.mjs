import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { sha256 } from '../capture/layout.mjs';
import { ingestCapture, ingestFiles } from '../casebook/intake.mjs';
import { readBounded } from '../casebook/objects.mjs';
import { auditPin, pinCase } from '../casebook/pins.mjs';
import { inspectRecords } from '../casebook/records.mjs';
import { auditCase, inspectTicket } from '../casebook/report.mjs';
import { exportCapsule, sealCase, verifyFile } from '../capsule/dispatch.mjs';
import {
  declare, DIGEST, LEFT, LOCAL_DIGEST, mixedExample, offer, packet, receiver, RIGHT,
  sender, T1, T2, take, THIRD, TICK, WALL,
} from '../fixtures/synthetic.mjs';

const ENTRY = fileURLToPath(new URL('../cli/relay.mjs', import.meta.url));

async function scratch(t) {
  const root = await mkdtemp(join(tmpdir(), 'relay-case-'));
  t.after(() => rm(root, { force: true, recursive: true }));
  return {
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

test('concurrent import of identical bytes publishes one complete immutable object', async t => {
  const ctx = await scratch(t);
  const bytes = receiver();
  const input = await ctx.file('receiver.raw', bytes);
  const attempts = await Promise.all(Array.from({ length: 12 }, () => ingestCapture(ctx.path, input)));
  assert.equal(new Set(attempts.map(value => value.digest)).size, 1);
  assert.equal(attempts.filter(value => value.status === 'stored').length, 1);
  assert.equal(attempts.filter(value => value.status === 'present').length, 11);
  const directory = join(ctx.path, 'captures');
  assert.deepEqual(await readdir(directory), [sha256(bytes)]);
  assert.deepEqual(await readFile(join(directory, sha256(bytes))), bytes);
  const report = await auditCase(ctx.path);
  assert.equal(report.totals.findings, 0);
  assert.equal(report.totals.streams, 1);
  assert.equal(report.handoffs[0].status, 'missing-offer');
  assert.equal(report.work[0].assessment, 'unproved-context');
});

test('mixed intake rejects a truncation while keeping valid captures and supports safe retry', async t => {
  const ctx = await scratch(t);
  const left = await ctx.file('sender.trace', sender());
  const badRight = await ctx.file('receiver.trace', receiver().subarray(0, -3));
  const result = await ingestFiles(ctx.path, [badRight, left]);
  assert.equal(result.rejected, 1);
  assert.deepEqual(result.results.map(value => value.status), ['rejected', 'stored']);
  assert.equal(result.results[0].error.code, 'TRUNCATED_FRAME');
  assert.equal((await auditCase(ctx.path)).handoffs[0].status, 'missing-take');
  const right = await ctx.file('receiver.trace', receiver());
  const retry = await ingestFiles(ctx.path, [right, left]);
  assert.equal(retry.rejected, 0);
  assert.deepEqual(retry.results.map(value => value.status), ['stored', 'present']);
  assert.equal((await auditCase(ctx.path)).handoffs[0].status, 'linked');
  assert.equal((await auditCase(ctx.path)).totals.verifiedWork, 1);
  const absent = await inspectTicket(ctx.path, T2);
  assert.deepEqual(absent, { ticket: T2, status: 'not-observed', findings: [] });
});

test('a late incompatible version quarantines the stream but a prior pin keeps its evidence set', async t => {
  const ctx = await scratch(t);
  const left = await ctx.file('sender.trace', sender());
  const right = await ctx.file('receiver.trace', receiver());
  await ingestFiles(ctx.path, [left, right]);
  const current = await auditCase(ctx.path);
  const pin = await pinCase(ctx.path);
  assert.equal(pin.captures, 2);
  assert.equal(pin.status, 'stored');
  assert.equal((await pinCase(ctx.path)).status, 'present');

  const variant = receiver({ digest: LOCAL_DIGEST });
  const replacement = await ctx.file('variant.trace', variant);
  await ingestCapture(ctx.path, replacement);
  const report = await auditCase(ctx.path);
  assert.deepEqual(report.findings, [
    { code: 'stream-variants', stream: RIGHT, evidence: [sha256(receiver()), sha256(variant)].sort() },
  ]);
  assert.equal(report.totals.streams, 1);
  assert.equal(report.handoffs[0].status, 'missing-take');
  assert.deepEqual(report.work, []);
  const { pin: returnedPin, ...pinned } = await auditPin(ctx.path, pin.digest);
  assert.equal(returnedPin, pin.digest);
  assert.deepEqual(pinned, current);
  assert.equal(pinned.handoffs[0].status, 'linked');
  await assert.rejects(sealCase(ctx.path), { code: 'CASE_INTEGRITY' });
  await assert.rejects(pinCase(ctx.path), { code: 'PIN_INTEGRITY' });
});

test('tampering or removal of a stored object is visible and prevents false sealing', async t => {
  const ctx = await scratch(t);
  const left = await ctx.file('sender.trace', sender());
  const right = await ctx.file('receiver.trace', receiver());
  const { results } = await ingestFiles(ctx.path, [left, right]);
  const pin = await pinCase(ctx.path);
  const stored = join(ctx.path, 'captures', results[1].digest);
  await writeFile(stored, sender());
  let report = await auditCase(ctx.path);
  assert.equal(report.findings[0].code, 'invalid-evidence');
  assert.equal(report.findings[0].evidence, results[1].digest);
  assert.equal(report.findings[0].error.code, 'OBJECT_DIGEST');
  assert.equal(report.handoffs[0].status, 'missing-take');
  assert.equal(report.totals.verifiedWork, 0);
  assert.equal((await auditPin(ctx.path, pin.digest)).findings[0].error.code, 'OBJECT_DIGEST');
  await assert.rejects(ingestCapture(ctx.path, right), { code: 'OBJECT_DIGEST' });
  await assert.rejects(sealCase(ctx.path), { code: 'CASE_INTEGRITY' });

  await rm(stored);
  report = await auditPin(ctx.path, pin.digest);
  assert.equal(report.findings[0].error.code, 'ENOENT');
  const restored = await ingestCapture(ctx.path, right);
  assert.equal(restored.digest, results[1].digest);
  assert.equal((await auditPin(ctx.path, pin.digest)).handoffs[0].status, 'linked');
  assert.equal((await sealCase(ctx.path)).handoffs, 1);
});

test('focused inspection joins provenance to exact frame ranges in the immutable raw object', async t => {
  const ctx = await scratch(t);
  const left = await ctx.file('sender.trace', sender());
  const right = await ctx.file('receiver.trace', receiver());
  await ingestFiles(ctx.path, [left, right]);
  const lookup = await inspectTicket(ctx.path, T1);
  assert.equal(lookup.status, 'linked');
  assert.equal(lookup.cycle, null);
  assert.equal(lookup.work[0].assessment, 'verified-context');
  assert.deepEqual(lookup.evidence.map(value => value.records), [
    [{ sequence: 2, roles: ['declaration'] }, { sequence: 3, roles: ['offer'] }],
    [
      { sequence: 2, roles: ['declaration'] }, { sequence: 3, roles: ['take'] },
      { sequence: 4, roles: ['start'] }, { sequence: 5, roles: ['stop'] },
    ],
  ]);
  const at = await inspectRecords(ctx.path, lookup.evidence[1].digest, '1', '3');
  assert.equal(at.stream, RIGHT);
  assert.equal(at.order, 'big');
  assert.equal(at.records[0].wallNs, WALL.toString());
  assert.equal(at.records[2].tick, (TICK + 24n).toString());
  const frame = at.records[2];
  assert.equal(frame.offset, lookup.handoff.takes[0].offset);
  assert.equal(frame.byteLength, 44);
  assert.equal(frame.raw, receiver().subarray(frame.offset, frame.offset + frame.byteLength).toString('hex'));
  const tail = await inspectRecords(ctx.path, lookup.evidence[1].digest, '6');
  assert.equal(tail.records[0].offset + tail.records[0].byteLength, receiver().length);
  await assert.rejects(inspectRecords(ctx.path, lookup.evidence[1].digest, '003'), { code: 'RECORD_BOUND' });
  await assert.rejects(inspectRecords(ctx.path, lookup.evidence[1].digest, '4', '3'), { code: 'RECORD_RANGE' });
  await assert.rejects(inspectRecords(ctx.path, lookup.evidence[1].digest, '1', '7'), { code: 'RECORD_RANGE' });
  await assert.rejects(inspectRecords(ctx.path, '../captures', '2'), { code: 'OBJECT_ID' });
});

test('cycle witnesses reference the other ticket even during single-ticket inspection', async t => {
  const ctx = await scratch(t);
  const left = await ctx.file('a.trace', packet(LEFT, [declare(1), take(2, T2), offer(3)]));
  const right = await ctx.file('b.trace', packet(RIGHT, [declare(1), take(2), offer(3, T2)]));
  const third = await ctx.file('c.trace', packet(THIRD, [declare(1)]));
  await ingestFiles(ctx.path, [right, third, left]);
  const lookup = await inspectTicket(ctx.path, T1);
  assert.equal(lookup.status, 'causal-cycle');
  assert.equal(lookup.shareable, false);
  assert.equal(lookup.evidence.length, 2);
  assert.deepEqual(lookup.cycle.filter(edge => edge.ticket).map(edge => edge.ticket), [T1, T2]);
  assert.deepEqual(lookup.evidence[0].records, [
    { sequence: 1, roles: ['declaration'] },
    { sequence: 2, roles: ['cycle'] },
    { sequence: 3, roles: ['offer', 'cycle'] },
  ]);
  assert.equal((await sealCase(ctx.path)).handoffs, 0);
});

test('public export exposes only confirmed bilateral sharing and comes back byte-for-byte after retry', async t => {
  const ctx = await scratch(t);
  const { left, right } = mixedExample();
  await ingestFiles(ctx.path, [await ctx.file('sender.trace', left), await ctx.file('recv.trace', right)]);
  const report = await auditCase(ctx.path);
  assert.deepEqual(report.totals, {
    streams: 2, findings: 0, linked: 2, shareable: 1, unresolved: 0, verifiedWork: 2,
  });
  const privateHandoff = report.handoffs.find(item => item.ticket === T2);
  assert.equal(privateHandoff.offers[0].artifact.label, 'private memory label');
  const seal = await sealCase(ctx.path);
  assert.equal(seal.handoffs, 1);
  assert.equal((await sealCase(ctx.path)).digest, seal.digest);
  assert.equal((await sealCase(ctx.path)).status, 'present');
  const bytes = await exportCapsule(ctx.path, seal.digest);
  for (const term of [LOCAL_DIGEST, LEFT, RIGHT, T1, T2, 'private memory label', 'local sender alias']) {
    assert.ok(!bytes.includes(term), term);
  }
  const publicPath = await ctx.file('portable.json', bytes);
  const portable = await verifyFile(publicPath);
  assert.equal(portable.capsuleId, seal.capsuleId);
  assert.deepEqual(portable.handoffs[0], {
    id: sha256('relay-handoff/1:' + T1 + ':' + DIGEST), artifactSha256: DIGEST,
    kind: 'document', elapsedNs: '14', completed: true,
  });
  await writeFile(join(ctx.path, 'capsules', seal.digest), Buffer.from('{}'));
  await assert.rejects(exportCapsule(ctx.path, seal.digest), { code: 'OBJECT_DIGEST' });
});

test('the CLI exposes artifact recovery and exit status without leaking private report data on export', async t => {
  const ctx = await scratch(t);
  const { left, right } = mixedExample();
  const lPath = await ctx.file('left.bin', left);
  const rPath = await ctx.file('right.bin', right);
  const badPath = await ctx.file('bad.bin', Buffer.from([10, 9, 0]));
  const ingest = cli('ingest', ctx.path, rPath, badPath, lPath);
  assert.equal(ingest.status, 1);
  assert.equal(ingest.stderr, '');
  const intake = JSON.parse(ingest.stdout);
  assert.deepEqual(intake.results.map(value => value.status), ['stored', 'rejected', 'stored']);
  const pin = cli('pin', ctx.path);
  assert.equal(pin.status, 0);
  const fromPin = cli('audit-pin', ctx.path, JSON.parse(pin.stdout).digest);
  assert.equal(fromPin.status, 0);
  assert.equal(JSON.parse(fromPin.stdout).totals.verifiedWork, 2);
  const audit = cli('audit', ctx.path);
  assert.equal(audit.status, 0);
  assert.equal(JSON.parse(audit.stdout).totals.shareable, 1);
  const sealed = cli('seal', ctx.path);
  assert.equal(sealed.status, 0);
  const exported = cli('export', ctx.path, JSON.parse(sealed.stdout).digest);
  assert.equal(exported.status, 0);
  assert.ok(!exported.stdout.includes(T2));
  assert.ok(!exported.stdout.includes('\r'));
  const readBack = cli('verify', await ctx.file('contract.json', exported.stdout));
  assert.equal(readBack.status, 0);
  assert.equal(JSON.parse(readBack.stdout).handoffs[0].completed, true);
  const wronglyCalled = cli('inspect', ctx.path);
  assert.equal(wronglyCalled.status, 2);
  assert.equal(wronglyCalled.stdout, '');
  assert.equal(JSON.parse(wronglyCalled.stderr).error, 'USAGE');
  const badVerify = cli('verify', badPath);
  assert.equal(badVerify.status, 1);
  assert.equal(JSON.parse(badVerify.stderr).error, 'CAPSULE_JSON');
});

test('bounded reads reject oversized or non-file inputs before parsing', async t => {
  const ctx = await scratch(t);
  await mkdir(ctx.path);
  await assert.rejects(readBounded(ctx.path, 1000), { code: 'INPUT_TYPE' });
  const path = await ctx.file('oversize.bin', Buffer.alloc(101, 0x01));
  await assert.rejects(readBounded(path, 100), { code: 'INPUT_SIZE' });
  assert.equal((await readBounded(path, 101)).length, 101);
});
