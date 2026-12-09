import { reject } from '../capture/layout.mjs';
import { verifyFile } from './dispatch.mjs';

function observedChange(before, after) {
  if (before.artifactSha256 !== after.artifactSha256 || before.kind !== after.kind) {
    reject('CAPSULE_ID_CONFLICT', 'A stable handoff identifier describes incompatible artifacts', { id: before.id });
  }
  const fields = {};
  if (before.elapsedNs !== after.elapsedNs) {
    fields.elapsedNs = { before: before.elapsedNs, after: after.elapsedNs };
  }
  if (before.completed !== after.completed) {
    fields.completed = { before: before.completed, after: after.completed };
  }
  return Object.keys(fields).length ? { id: before.id, fields } : null;
}

function compareHandoffs(before, after) {
  const onlyBefore = [];
  const onlyAfter = [];
  const changed = [];
  let unchanged = 0;
  let left = 0;
  let right = 0;

  while (left < before.length || right < after.length) {
    const prior = before[left];
    const later = after[right];
    if (prior && later && prior.id === later.id) {
      const change = observedChange(prior, later);
      if (change) {
        changed.push(change);
      } else {
        unchanged++;
      }
      left++;
      right++;
    } else if (prior && (!later || prior.id < later.id)) {
      onlyBefore.push(prior.id);
      left++;
    } else {
      onlyAfter.push(later.id);
      right++;
    }
  }

  return { onlyBefore, onlyAfter, changed, unchanged };
}

export async function compareFiles(beforePath, afterPath) {
  const before = await verifyFile(beforePath);
  const after = await verifyFile(afterPath);
  const differences = compareHandoffs(before.handoffs, after.handoffs);
  return {
    format: 'relay-capsule-comparison/1',
    before: before.capsuleId,
    after: after.capsuleId,
    ...differences,
  };
}
