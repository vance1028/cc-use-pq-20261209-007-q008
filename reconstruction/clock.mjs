const NS_PER_SECOND = 1_000_000_000n;
const PARTS_PER_MILLION = 1_000_000n;
const MAX_DRIFT_PPM = 1_000n;

function linkAnchor(left, right, frequency) {
  if (!left.usable || !right.usable) {
    return 'clock-anchor-conflict';
  }
  const elapsed = right.wallNs - left.wallNs;
  if (elapsed <= 0n) {
    return 'clock-nonmonotone';
  }
  const observed = elapsed * frequency;
  const nominal = (right.tick - left.tick) * NS_PER_SECOND;
  const gap = observed >= nominal ? observed - nominal : nominal - observed;
  return gap * PARTS_PER_MILLION > nominal * MAX_DRIFT_PPM ? 'clock-drift' : null;
}

function lookupAnchor(anchors, tick) {
  let left = 0;
  let right = anchors.length;
  while (left < right) {
    const pivot = Math.floor((left + right) / 2);
    if (anchors[pivot].tick < tick) {
      left = pivot + 1;
    } else {
      right = pivot;
    }
  }
  return left;
}

export function reconstructClock(events, frequency) {
  const anchors = [];
  const diagnostics = [];
  const segments = [];
  for (const event of events) {
    if (event.kind !== 'sync') {
      continue;
    }
    const last = anchors.at(-1);
    if (last?.tick === event.tick) {
      if (last.wallNs !== event.wallNs) {
        last.usable = false;
        diagnostics.push({ code: 'clock-anchor-conflict', sequence: event.sequence });
      }
    } else {
      anchors.push({ tick: event.tick, wallNs: event.wallNs, usable: true, sequence: event.sequence });
    }
  }

  for (let index = 1; index < anchors.length; index++) {
    const left = anchors[index - 1];
    const right = anchors[index];
    const problem = linkAnchor(left, right, BigInt(frequency));
    segments.push({ left, right, problem });
    if (problem && problem !== 'clock-anchor-conflict') {
      diagnostics.push({ code: problem, sequence: right.sequence, previous: left.sequence });
    }
  }

  return {
    diagnostics,
    summary: {
      anchors: anchors.length,
      usableAnchors: anchors.filter(anchor => anchor.usable).length,
      calibratedSegments: segments.filter(segment => !segment.problem).length,
      rejectedSegments: segments.filter(segment => segment.problem).length,
    },
    timeAt(tick) {
      const index = lookupAnchor(anchors, tick);
      const anchor = anchors[index];
      if (anchor?.tick === tick) {
        return anchor.usable ? anchor.wallNs : null;
      }
      const segment = segments[index - 1];
      if (!segment || segment.problem) {
        return null;
      }
      const { left, right } = segment;
      return left.wallNs + (tick - left.tick) * (right.wallNs - left.wallNs) / (right.tick - left.tick);
    },
  };
}

export function relateTimes(send, receive) {
  if (send === null || receive === null) {
    return { status: 'unclocked', elapsedNs: null };
  }
  if (receive < send) {
    return { status: 'reversed', elapsedNs: null };
  }
  return { status: 'measured', elapsedNs: (receive - send).toString() };
}
