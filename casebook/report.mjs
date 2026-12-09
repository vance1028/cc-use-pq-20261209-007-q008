import { DIGEST_PATTERN, reject } from '../capture/layout.mjs';
import { evaluateCase } from '../reconstruction/evaluate.mjs';
import { loadEvidence } from './intake.mjs';

const TICKET_PATTERN = /^[0-9a-f]{32}$/u;

export async function auditCase(casePath) {
  const { streams, findings } = await loadEvidence(casePath);
  return evaluateCase(streams, findings);
}

function includeSequence(index, stream, sequence, role) {
  if (sequence === null) {
    return;
  }
  let entry = index.get(stream);
  if (!entry) {
    entry = new Map();
    index.set(stream, entry);
  }
  let roles = entry.get(sequence);
  if (!roles) {
    roles = new Set();
    entry.set(sequence, roles);
  }
  roles.add(role);
}

function collectReferences(handoff, work) {
  const references = new Map();
  for (const [side, endpoints] of [['offer', handoff.offers], ['take', handoff.takes]]) {
    for (const endpoint of endpoints) {
      includeSequence(references, endpoint.stream, endpoint.sequence, side);
      if (endpoint.artifact) {
        includeSequence(references, endpoint.stream, endpoint.artifact.declaredAt, 'declaration');
      }
    }
  }
  for (const run of work) {
    includeSequence(references, run.stream, run.startedAt, 'start');
    includeSequence(references, run.stream, run.stoppedAt, 'stop');
  }
  return references;
}

// The case is evaluated before filtering. A selected ticket cannot become
// shareable just because the operator hid other tickets from their view.
export async function inspectTicket(casePath, ticket) {
  if (typeof ticket !== 'string' || !TICKET_PATTERN.test(ticket)) {
    reject('TICKET_ID', 'Expected a lowercase 16-byte ticket identifier');
  }
  const { streams, findings } = await loadEvidence(casePath);
  const report = evaluateCase(streams, findings, ticket);
  const handoff = report.handoffs.find(entry => entry.ticket === ticket);
  if (!handoff) {
    return { ticket, status: 'not-observed', findings: report.findings };
  }
  const work = report.work.filter(run => run.ticket === ticket);
  const references = collectReferences(handoff, work);
  for (const edge of report.cycle ?? []) {
    includeSequence(references, edge.from.stream, edge.from.sequence, 'cycle');
    includeSequence(references, edge.to.stream, edge.to.sequence, 'cycle');
  }
  const evidence = [];
  for (const stream of report.streams) {
    const rolesAt = references.get(stream.stream);
    if (!rolesAt) {
      continue;
    }
    const records = [...rolesAt.entries()].sort(([left], [right]) => left - right)
      .map(([sequence, roles]) => ({ sequence, roles: [...roles] }));
    evidence.push({
      stream: stream.stream,
      digest: stream.evidence,
      records,
      diagnostics: stream.diagnostics.filter(issue => rolesAt.has(issue.sequence)),
    });
  }

  return {
    ticket,
    status: handoff.status,
    timing: handoff.timing,
    shareable: handoff.shareable,
    handoff,
    cycle: report.cycle ?? null,
    work,
    evidence,
    findings: report.findings,
  };
}

export function assertObjectId(digest) {
  if (typeof digest !== 'string' || !DIGEST_PATTERN.test(digest)) {
    reject('OBJECT_ID', 'Expected a lowercase SHA-256 object identifier');
  }
}
