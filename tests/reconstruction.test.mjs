import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sha256 } from '../capture/layout.mjs';
import { readCapture } from '../capture/read.mjs';
import { reconstructClock, relateTimes } from '../reconstruction/clock.mjs';
import { reconstructStream } from '../reconstruction/stream.mjs';
import { evaluateCase } from '../reconstruction/evaluate.mjs';
import {
  declare, DIGEST, LEFT, LOCAL_DIGEST, offer, packet, receiver, RIGHT, sender,
  start, stop, sync, T1, T2, take, THIRD, TICK, WALL,
} from '../fixtures/synthetic.mjs';

const TAIL = '75'.repeat(16);
const decode = bytes => reconstructStream(readCapture(bytes), sha256(bytes));
const pair = (left, right) => evaluateCase([decode(left), decode(right)], []);

test('interpolation uses integer arithmetic and stays inside validated anchor spans', () => {
  const ns = 9_007_199_254_800_011n;
  const events = readCapture(packet(LEFT, [
    sync(0, ns), sync(10_000, ns + 10_001n), sync(20_000, ns + 20_000n),
  ])).events;
  const clock = reconstructClock(events, 1_000_000_000);
  assert.deepEqual(clock.diagnostics, []);
  assert.deepEqual(clock.summary, {
    anchors: 3, usableAnchors: 3, calibratedSegments: 2, rejectedSegments: 0,
  });
  assert.equal(clock.timeAt(TICK - 1n), null);
  assert.equal(clock.timeAt(TICK), ns);
  assert.equal(clock.timeAt(TICK + 7_500n), ns + 7_500n);
  assert.equal(clock.timeAt(TICK + 10_000n), ns + 10_001n);
  assert.equal(clock.timeAt(TICK + 11_000n), ns + 11_000n);
  assert.equal(clock.timeAt(TICK + 20_001n), null);
  assert.deepEqual(relateTimes(ns + 1n, ns + 1n), { status: 'measured', elapsedNs: '0' });
  assert.deepEqual(relateTimes(ns + 1n, ns), { status: 'reversed', elapsedNs: null });
  assert.deepEqual(relateTimes(null, ns), { status: 'unclocked', elapsedNs: null });
});

test('invalid calibration segments remain unknown while later trustworthy anchors recover', () => {
  const events = readCapture(packet(LEFT, [
    sync(0), sync(10, WALL - 1n), sync(20, WALL + 6n),
    sync(20, WALL + 8n), sync(30, WALL + 55n), sync(40, WALL + 65n),
  ])).events;
  const clock = reconstructClock(events, 1_000_000_000);
  assert.equal(clock.timeAt(TICK + 1n), null);
  assert.equal(clock.timeAt(TICK + 20n), null);
  assert.equal(clock.timeAt(TICK + 24n), null);
  assert.equal(clock.timeAt(TICK + 35n), WALL + 60n);
  assert.deepEqual(clock.diagnostics, [
    { code: 'clock-anchor-conflict', sequence: 4 },
    { code: 'clock-nonmonotone', sequence: 2, previous: 1 },
  ]);
  assert.deepEqual(clock.summary, {
    anchors: 5, usableAnchors: 4, calibratedSegments: 1, rejectedSegments: 3,
  });
  const unsupportedSlope = reconstructClock(readCapture(packet(LEFT, [
    sync(0), sync(10, WALL + 20n),
  ])).events, 1_000_000_000);
  assert.equal(unsupportedSlope.timeAt(TICK + 5n), null);
  assert.equal(unsupportedSlope.diagnostics[0].code, 'clock-drift');
});

test('a later duplicate handle invalidates future usage while preserving earlier provenance', () => {
  const source = packet(LEFT, [
    declare(1, { label: 'first' }), offer(2), declare(3, { label: 'replacement', digest: LOCAL_DIGEST }),
    offer(4, T2), offer(5, TAIL, 80),
  ]);
  const stream = decode(source);
  assert.equal(stream.endpoints[0].artifact.label, 'first');
  assert.equal(stream.endpoints[0].artifact.declaredAt, 1);
  assert.equal(stream.endpoints[1].artifact, null);
  assert.equal(stream.endpoints[2].artifact, null);
  assert.deepEqual(stream.diagnostics, [
    { code: 'handle-redeclared', sequence: 3, handle: 1, declaredAt: 1 },
    { code: 'ambiguous-handle', sequence: 4, handle: 1 },
    { code: 'undeclared-handle', sequence: 5, handle: 80 },
  ]);
  const inspected = pair(source, receiver());
  assert.equal(inspected.handoffs[0].status, 'linked');
  assert.equal(inspected.handoffs[0].timing.elapsedNs, null);
  assert.equal(inspected.handoffs[1].status, 'missing-take');
});

test('joins require independent streams, verified identity and noncontradictory time', () => {
  const match = pair(sender(), receiver());
  assert.equal(match.handoffs[0].status, 'linked');
  assert.deepEqual(match.handoffs[0].timing, { status: 'measured', elapsedNs: '14' });
  assert.equal(match.handoffs[0].offers[0].tick, (TICK + 10n).toString());
  assert.equal(match.handoffs[0].takes[0].wallNs, (WALL + 24n).toString());
  assert.deepEqual(match.work[0], {
    stream: RIGHT, id: 7, startedAt: 4, stoppedAt: 5, durationTicks: '14',
    outcome: 'completed', assessment: 'verified-context', takeSequence: 3, ticket: T1,
  });
  assert.equal(match.totals.verifiedWork, 1);
  assert.equal(pair(sender(), receiver({ shift: -15 })).handoffs[0].status, 'time-conflict');
  assert.equal(pair(sender(), receiver({ digest: LOCAL_DIGEST })).handoffs[0].status, 'artifact-mismatch');
  const kindMismatch = packet(RIGHT, [declare(1, { artifact: 2 }), take(5)]);
  assert.equal(pair(sender(), kindMismatch).handoffs[0].status, 'artifact-mismatch');
  const withoutCatalog = packet(RIGHT, [take(5)]);
  assert.equal(pair(sender(), withoutCatalog).handoffs[0].status, 'unresolved-artifact');
  const bothHere = decode(packet(LEFT, [declare(1), offer(4), take(8)]));
  assert.equal(evaluateCase([bothHere], []).handoffs[0].status, 'same-stream');
});

test('work attribution distinguishes duplicate consumer, late reference, repeated run and local work', () => {
  const receiverDuplicate = packet(RIGHT, [
    declare(0), take(1), start(2, 7, 2), stop(3), start(4, 8, 2),
    stop(5, 8), start(6, 9, 14), stop(7, 9, 1), start(8, 10, 0),
    stop(9, 99), start(10, 11, 0), stop(11, 11), stop(12, 11), start(13, 11, 0),
  ]);
  const inspected = pair(sender(), receiverDuplicate);
  assert.equal(inspected.totals.linked, 1);
  assert.equal(inspected.totals.verifiedWork, 0);
  assert.deepEqual(inspected.work.map(({ id, outcome, assessment }) => [id, outcome, assessment]), [
    [7, 'completed', 'ambiguous-work'], [8, 'completed', 'ambiguous-work'],
    [9, 'failed', 'unproved-context'], [10, 'open', 'local-work'],
    [11, 'completed', 'ambiguous-work'],
  ]);
  assert.deepEqual(inspected.streams[1].diagnostics.map(value => value.code), [
    'take-consumed-twice', 'run-without-take', 'orphan-stop', 'run-stopped-twice', 'run-restarted',
  ]);
});

test('cross-stream cycles exclude members and preserve an unrelated outgoing handoff', () => {
  const left = decode(packet(LEFT, [declare(0), take(1, T2), offer(2), offer(4, TAIL)]));
  const right = decode(packet(RIGHT, [declare(0), take(1), offer(2, T2)]));
  const third = decode(packet(THIRD, [declare(0, { digest: DIGEST }), take(10, TAIL)]));
  const inspected = evaluateCase([left, right, third], [], T1);
  assert.deepEqual(inspected.handoffs.map(({ ticket, status }) => [ticket, status]), [
    [T1, 'causal-cycle'], [T2, 'causal-cycle'], [TAIL, 'linked'],
  ]);
  assert.deepEqual(inspected.cycle, [
    { from: { stream: LEFT, sequence: 3 }, to: { stream: RIGHT, sequence: 2 }, relation: 'handoff', ticket: T1 },
    { from: { stream: RIGHT, sequence: 2 }, to: { stream: RIGHT, sequence: 3 }, relation: 'stream-order' },
    { from: { stream: RIGHT, sequence: 3 }, to: { stream: LEFT, sequence: 2 }, relation: 'handoff', ticket: T2 },
    { from: { stream: LEFT, sequence: 2 }, to: { stream: LEFT, sequence: 3 }, relation: 'stream-order' },
  ]);
  assert.equal(inspected.handoffs[2].shareable, true);
  assert.equal(inspected.handoffs[2].timing.status, 'unclocked');
  assert.equal(inspected.handoffs[0].shareable, false);
});

test('ticket matches never silently prefer one among extra distinct observations', () => {
  const first = decode(sender());
  const second = decode(receiver());
  const extra = decode(packet(THIRD, [declare(0, { digest: LOCAL_DIGEST }), offer(1)]));
  const inspected = evaluateCase([first, second, extra], []);
  assert.equal(inspected.totals.unresolved, 1);
  assert.equal(inspected.handoffs[0].status, 'ambiguous-ticket');
  assert.deepEqual(inspected.handoffs[0].offers.map(value => value.stream), [LEFT, THIRD]);
  assert.equal(inspected.work[0].assessment, 'unproved-context');
  assert.equal(inspected.handoffs[0].shareable, false);
});
