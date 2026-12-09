import { reconstructClock } from './clock.mjs';

function recordIssue(diagnostics, event, code, data = {}) {
  diagnostics.push({ code, sequence: event.sequence, ...data });
}

function declareArtifact(directory, diagnostics, event) {
  const existing = directory.get(event.handle);
  if (existing) {
    directory.set(event.handle, { first: existing.first, artifact: null });
    recordIssue(diagnostics, event, 'handle-redeclared', {
      handle: event.handle,
      declaredAt: existing.first,
    });
    return;
  }
  directory.set(event.handle, {
    first: event.sequence,
    artifact: {
      handle: event.handle,
      digest: event.digest,
      visibility: event.visibility,
      artifactKind: event.artifactKind,
      label: event.label,
      declaredAt: event.sequence,
    },
  });
}

function observeEndpoint(state, event) {
  const directoryEntry = state.directory.get(event.handle);
  const endpoint = {
    side: event.kind,
    sequence: event.sequence,
    stream: state.stream,
    ticket: event.ticket,
    offset: event.offset,
    tick: event.tick,
    wallNs: state.clock.timeAt(event.tick),
    handle: event.handle,
    artifact: directoryEntry?.artifact ?? null,
  };
  if (endpoint.artifact === null) {
    const issue = directoryEntry ? 'ambiguous-handle' : 'undeclared-handle';
    recordIssue(state.diagnostics, event, issue, { handle: event.handle });
  }
  state.endpoints.push(endpoint);
  if (event.kind === 'take') {
    state.takes.set(event.sequence, endpoint);
  }
}

function startWork(state, event) {
  const existing = state.runs.get(event.run);
  if (existing) {
    existing.ambiguous = true;
    recordIssue(state.diagnostics, event, 'run-restarted', { run: event.run, startedAt: existing.sequence });
    return;
  }
  const take = state.takes.get(event.takeSequence) ?? null;
  if (event.takeSequence !== 0 && take === null) {
    recordIssue(state.diagnostics, event, 'run-without-take', {
      run: event.run,
      referenced: event.takeSequence,
    });
  }
  const run = {
    id: event.run,
    stream: state.stream,
    sequence: event.sequence,
    takeSequence: event.takeSequence,
    take,
    outcome: null,
    stoppedAt: null,
    ambiguous: false,
    sharedTake: false,
    tick: event.tick,
    durationTicks: null,
  };
  state.runs.set(run.id, run);
  if (take) {
    const firstConsumer = state.consumers.get(take.sequence);
    if (firstConsumer) {
      firstConsumer.sharedTake = true;
      run.sharedTake = true;
      recordIssue(state.diagnostics, event, 'take-consumed-twice', {
        run: event.run,
        sequenceTaken: take.sequence,
        previousRun: firstConsumer.id,
      });
    } else {
      state.consumers.set(take.sequence, run);
    }
  }
}

function stopWork(state, event) {
  const run = state.runs.get(event.run);
  if (!run) {
    recordIssue(state.diagnostics, event, 'orphan-stop', { run: event.run });
    return;
  }
  if (run.stoppedAt !== null) {
    run.ambiguous = true;
    recordIssue(state.diagnostics, event, 'run-stopped-twice', { run: event.run, stoppedAt: run.stoppedAt });
    return;
  }
  run.stoppedAt = event.sequence;
  run.outcome = event.outcome;
  run.durationTicks = (event.tick - run.tick).toString();
}

export function reconstructStream(capture, evidence) {
  const clock = reconstructClock(capture.events, capture.frequency);
  const state = {
    stream: capture.stream,
    clock,
    diagnostics: [...clock.diagnostics],
    directory: new Map(),
    endpoints: [],
    takes: new Map(),
    runs: new Map(),
    consumers: new Map(),
  };

  for (const event of capture.events) {
    switch (event.kind) {
      case 'declare':
        declareArtifact(state.directory, state.diagnostics, event);
        break;
      case 'offer':
      case 'take':
        observeEndpoint(state, event);
        break;
      case 'start':
        startWork(state, event);
        break;
      case 'stop':
        stopWork(state, event);
        break;
    }
  }

  state.diagnostics.sort((left, right) => left.sequence - right.sequence);
  return {
    evidence,
    stream: capture.stream,
    order: capture.order,
    version: capture.version,
    frequency: capture.frequency,
    recordCount: capture.count,
    clock: clock.summary,
    endpoints: state.endpoints,
    diagnostics: state.diagnostics,
    runs: [...state.runs.values()],
  };
}
