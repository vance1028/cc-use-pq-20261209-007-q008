import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { buildCapsule } from '../capsule/codec.mjs';
import { compareFiles } from '../capsule/compare.mjs';

function receipt(key, elapsedNs = null, completed = false) {
  return {
    id: key.repeat(32), artifactSha256: 'f7'.repeat(32),
    kind: 'knowledge', elapsedNs, completed,
  };
}

async function makeFiles(t, before, after) {
  const dir = await mkdtemp(join(tmpdir(), 'relay-compare-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const first = join(dir, 'first.json');
  const second = join(dir, 'second.json');
  await writeFile(first, buildCapsule(before).bytes);
  await writeFile(second, buildCapsule(after).bytes);
  return [first, second];
}

test('comparison separates disappearance, late evidence, unchanged handoffs and revised observations', async t => {
  const [first, second] = await makeFiles(t,
    [receipt('11'), receipt('22'), receipt('44', '1'), receipt('55', '10', true)],
    [receipt('22', '1', true), receipt('33'), receipt('44', '1'), receipt('55', null, true), receipt('66')]);
  const result = await compareFiles(first, second);
  assert.deepEqual(result.onlyBefore, [receipt('11').id]);
  assert.deepEqual(result.onlyAfter, [receipt('33').id, receipt('66').id]);
  assert.equal(result.unchanged, 1);
  assert.deepEqual(result.changed, [
    {
      id: receipt('22').id,
      fields: { elapsedNs: { before: null, after: '1' }, completed: { before: false, after: true } },
    },
    { id: receipt('55').id, fields: { elapsedNs: { before: '10', after: null } } },
  ]);
  assert.equal(result.format, 'relay-capsule-comparison/1');
  assert.notEqual(result.before, result.after);
  const identical = await compareFiles(first, first);
  assert.equal(identical.unchanged, 4);
  assert.deepEqual(identical.changed, []);
});

test('comparison rejects invalid inputs and conflicting claims about the same handoff identity', async t => {
  const [first, second] = await makeFiles(t, [receipt('11')],
    [{ ...receipt('11'), artifactSha256: '91'.repeat(32) }]);
  await assert.rejects(compareFiles(first, second), error => {
    assert.equal(error.code, 'CAPSULE_ID_CONFLICT');
    assert.equal(error.details.id, receipt('11').id);
    return true;
  });
  await writeFile(second, '{}');
  await assert.rejects(compareFiles(first, second), { code: 'CAPSULE_FIELDS' });
  await writeFile(first, 'corrupt');
  await assert.rejects(compareFiles(first, second), { code: 'CAPSULE_JSON' });
});
