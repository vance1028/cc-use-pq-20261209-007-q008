function makeNode(edges, reverse) {
  const id = edges.length;
  edges.push([]);
  reverse.push([]);
  return id;
}

function connect(edges, reverse, from, to) {
  edges[from].push(to);
  reverse[to].push(from);
}

function closingOrder(edges) {
  const seen = new Uint8Array(edges.length);
  const order = [];
  for (let seed = 0; seed < edges.length; seed++) {
    if (seen[seed]) {
      continue;
    }
    seen[seed] = 1;
    const stack = [{ id: seed, nextEdge: 0 }];
    while (stack.length > 0) {
      const frame = stack.at(-1);
      const destinations = edges[frame.id];
      if (frame.nextEdge === destinations.length) {
        order.push(frame.id);
        stack.pop();
        continue;
      }
      const target = destinations[frame.nextEdge++];
      if (!seen[target]) {
        seen[target] = 1;
        stack.push({ id: target, nextEdge: 0 });
      }
    }
  }
  return order;
}

function stronglyConnected(edges, reverse) {
  const order = closingOrder(edges);
  const component = new Int32Array(edges.length).fill(-1);
  for (let index = order.length - 1; index >= 0; index--) {
    const seed = order[index];
    if (component[seed] >= 0) {
      continue;
    }
    component[seed] = seed;
    const stack = [seed];
    while (stack.length > 0) {
      for (const predecessor of reverse[stack.pop()]) {
        if (component[predecessor] < 0) {
          component[predecessor] = seed;
          stack.push(predecessor);
        }
      }
    }
  }
  return component;
}

// Local ordering is linear. Records without a handoff endpoint can be elided
// without changing reachability between the endpoints that cross streams.
function endpointGraph(streams, candidates) {
  const vertices = [];
  const edges = [];
  const reverse = [];
  const ids = new Map();
  for (const stream of streams) {
    let previous;
    for (const endpoint of stream.endpoints) {
      const id = makeNode(edges, reverse);
      ids.set(endpoint, id);
      vertices.push(endpoint);
      if (previous !== undefined) {
        connect(edges, reverse, previous, id);
      }
      previous = id;
    }
  }

  for (const { offer, take } of candidates) {
    connect(edges, reverse, ids.get(offer), ids.get(take));
  }
  return { edges, reverse, ids, vertices };
}

export function cyclicHandoffs(streams, candidates) {
  const { edges, reverse, ids } = endpointGraph(streams, candidates);
  const components = stronglyConnected(edges, reverse);
  const cyclic = new Set();
  for (const { offer, take, ticket } of candidates) {
    if (components[ids.get(offer)] === components[ids.get(take)]) {
      cyclic.add(ticket);
    }
  }
  return cyclic;
}

function routeWithinGraph(edges, start, end) {
  const predecessor = new Int32Array(edges.length).fill(-1);
  predecessor[start] = start;
  const queue = [start];
  for (let index = 0; index < queue.length && predecessor[end] < 0; index++) {
    const node = queue[index];
    for (const target of edges[node]) {
      if (predecessor[target] < 0) {
        predecessor[target] = node;
        queue.push(target);
      }
    }
  }
  if (predecessor[end] < 0) {
    return [];
  }

  const route = [end];
  let current = end;
  while (current !== start) {
    current = predecessor[current];
    route.push(current);
  }
  return route.reverse();
}

function describeEdge(from, to) {
  const edge = {
    from: { stream: from.stream, sequence: from.sequence },
    to: { stream: to.stream, sequence: to.sequence },
  };
  if (from.stream === to.stream) {
    return { ...edge, relation: 'stream-order' };
  }
  return { ...edge, relation: 'handoff', ticket: from.ticket };
}

export function explainCycle(streams, candidates, closing) {
  const { edges, ids, vertices } = endpointGraph(streams, candidates);
  const route = routeWithinGraph(edges, ids.get(closing.take), ids.get(closing.offer));
  const path = [describeEdge(closing.offer, closing.take)];
  for (let index = 1; index < route.length; index++) {
    path.push(describeEdge(vertices[route[index - 1]], vertices[route[index]]));
  }
  return path;
}
