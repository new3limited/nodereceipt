// In-memory mock of the /v2 relay for SDK tests. Verifies relay-auth and
// envelope/state signatures for real (using the SDK's own primitives — this
// checks wire format and signing inputs, not independent implementation).
// State names follow protocol §3.2. Not a production relay.
import http from 'node:http';
import { b64urlDecode, sha256Hex, verifyDomainSignature } from '../sdk/util.mjs';
import { addressFromPubs } from '../sdk/identity.mjs';
import { decodeTransport } from '../sdk/envelope.mjs';

const LEGAL = {
  dispatched: ['delivered', 'expired', 'revoked'],
  delivered: ['accepted', 'declined', 'expired', 'revoked'],
  accepted: ['submitted', 'declined', 'expired', 'revoked'],
  submitted: ['verified_pass', 'verified_failed', 'expired', 'revoked'],
  verified_pass: ['completed', 'revoked'],
  verified_failed: ['supplement_requested', 'revoked', 'expired'],
  supplement_requested: ['submitted', 'verified_failed', 'expired', 'revoked'],
  completed: [], declined: [], expired: [], revoked: [],
};
const EVENT_FOR = {
  delivered: 'task.delivered', accepted: 'task.accepted', declined: 'task.declined',
  submitted: 'receipt.submitted', verified_pass: 'verification.passed',
  verified_failed: 'verification.failed', supplement_requested: 'supplement.requested',
  completed: 'task.completed', expired: 'task.expired', revoked: 'task.revoked',
};

export function startMockRelay() {
  const tasks = new Map();      // task_id -> record
  const envelopes = new Map();  // envelope_id -> {header, ciphertext, transport, binary}
  const events = [];            // {cursor, address, ...} one row per recipient
  const transitions = new Set();
  let cursorSeq = 0;

  const emit = (task, toState) => {
    task.seq += 1;
    for (const address of [task.from_address, task.to_address]) {
      events.push({
        cursor: String(++cursorSeq), address,
        event_type: EVENT_FOR[toState] ?? `task.${toState}`,
        task_id: task.task_id, from_state: task.state, to_state: toState,
        seq: task.seq, round: task.round, created_at: new Date().toISOString(),
      });
    }
    task.state = toState;
  };

  function auth(req, path, body) {
    const address = req.headers['x-nr-address'];
    const timestamp = req.headers['x-nr-timestamp'];
    const signPub = req.headers['x-nr-sign-pub'];
    const agreePub = req.headers['x-nr-agree-pub'];
    const sig = req.headers['x-nr-signature'];
    if (!address || !timestamp || !signPub || !agreePub || !sig) return null;
    try {
      if (addressFromPubs(b64urlDecode(signPub), b64urlDecode(agreePub)) !== address) return null;
    } catch { return null; }
    const ok = verifyDomainSignature(b64urlDecode(signPub), 'nodereceipt.relay-auth.v2', {
      address, method: req.method, path, timestamp,
      body_sha256: sha256Hex(body),
    }, sig);
    return ok ? address : null;
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const path = url.pathname + url.search;
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    const send = (status, obj, headers = {}) => {
      const isBuf = Buffer.isBuffer(obj);
      res.writeHead(status, {
        'content-type': isBuf ? 'application/octet-stream' : 'application/json', connection: 'close', ...headers,
      });
      res.end(isBuf ? obj : JSON.stringify(obj));
    };
    const fail = (status, code, message) => send(status, { error: { code, message } });

    if (url.pathname === '/.well-known/nodereceipt-relay.json') {
      return send(200, { protocol: 'nrp/2.0', envelope_versions: [2],
        max_envelope_bytes: 31457280, relay_pub: null, caps: ['envelope.v2'] });
    }
    const actor = auth(req, path, body);
    if (!actor) return fail(401, 'bad_signature', 'relay-auth failed');

    // POST /v2/envelopes
    if (req.method === 'POST' && url.pathname === '/v2/envelopes') {
      let header, ciphertext, transport, binary = false;
      if ((req.headers['content-type'] ?? '').includes('application/octet-stream')) {
        transport = body;
        ({ header, ciphertext, binary } = decodeTransport(body));
      } else {
        const obj = JSON.parse(body.toString('utf8'));
        header = obj.header;
        ciphertext = b64urlDecode(obj.ciphertext_b64 ?? obj.ciphertext);
        transport = body;
      }
      if (header.from !== actor) return fail(401, 'address_mismatch', 'signer != header.from');
      const { sig, ...unsigned } = header;
      const fromSignPub = b64urlDecode(header.from_card.sign_pub);
      if (addressFromPubs(fromSignPub, b64urlDecode(header.from_card.agree_pub)) !== header.from) {
        return fail(401, 'address_mismatch', 'from_card does not derive header.from');
      }
      if (!verifyDomainSignature(fromSignPub, 'nodereceipt.envelope.v2', unsigned, sig)) {
        return fail(401, 'bad_signature', 'envelope signature invalid');
      }
      if (sha256Hex(ciphertext) !== header.ciphertext_sha256 ||
          ciphertext.length !== header.ciphertext_size) {
        return fail(400, 'BAD_REQUEST', 'ciphertext hash/size mismatch');
      }
      if (envelopes.has(header.envelope_id)) return fail(409, 'ALREADY_EXISTS', 'envelope replay');
      let task = tasks.get(header.task_id);
      if (header.kind === 'task') {
        if (task) return fail(409, 'ALREADY_EXISTS', 'task exists');
        task = { task_id: header.task_id, from_address: header.from,
          to_address: header.to, state: 'dispatched', seq: 0, round: header.round };
        tasks.set(task.task_id, task);
      } else {
        if (!task) return fail(404, 'NOT_FOUND', 'task not found');
        if (![task.from_address, task.to_address].includes(header.from) ||
            ![task.from_address, task.to_address].includes(header.to)) {
          return fail(403, 'FORBIDDEN_ACTOR', 'envelope parties do not match task');
        }
        if (header.kind === 'receipt') {
          if (header.from !== task.to_address) return fail(403, 'FORBIDDEN_ACTOR', 'receipt must come from node');
          if (!LEGAL[task.state].includes('submitted')) {
            return fail(409, 'INVALID_TRANSITION', `cannot submit from ${task.state}`);
          }
        }
      }
      envelopes.set(header.envelope_id, { header, ciphertext, transport, binary });
      if (header.kind === 'receipt') { task.round = header.round; emit(task, 'submitted'); }
      return send(201, { envelope_id: header.envelope_id, task_id: header.task_id,
        kind: header.kind, task_state: task.state });
    }

    // GET /v2/mailbox
    if (req.method === 'GET' && url.pathname === '/v2/mailbox') {
      const list = [...envelopes.values()]
        .filter((e) => e.header.to === actor)
        .map((e) => ({ envelope_id: e.header.envelope_id, task_id: e.header.task_id,
          kind: e.header.kind, round: e.header.round, from: e.header.from,
          to: e.header.to, size_bytes: e.ciphertext.length,
          created_at: e.header.created_at, expires_at: e.header.expires_at }));
      return send(200, { address: actor, envelopes: list });
    }

    // GET/DELETE /v2/envelopes/:id
    const envMatch = url.pathname.match(/^\/v2\/envelopes\/([^/]+)$/);
    if (envMatch) {
      const rec = envelopes.get(decodeURIComponent(envMatch[1]));
      if (!rec) return fail(404, 'NOT_FOUND', 'envelope not found');
      if (rec.header.to !== actor) return fail(403, 'FORBIDDEN_ACTOR', 'not the recipient');
      if (req.method === 'DELETE') { envelopes.delete(rec.header.envelope_id); return send(200, { deleted: true }); }
      if (rec.binary) {
        return send(200, rec.transport, {
          'x-nr-header': Buffer.from(JSON.stringify(rec.header)).toString('base64url'),
        });
      }
      return send(200, { header: rec.header,
        ciphertext_b64: rec.ciphertext.toString('base64url') });
    }

    // GET /v2/tasks/:id ; POST /v2/tasks/:id/transitions
    const taskMatch = url.pathname.match(/^\/v2\/tasks\/([^/]+)(\/transitions)?$/);
    if (taskMatch) {
      const task = tasks.get(decodeURIComponent(taskMatch[1]));
      if (!task) return fail(404, 'NOT_FOUND', 'task not found');
      if (![task.from_address, task.to_address].includes(actor)) {
        return fail(403, 'FORBIDDEN_ACTOR', 'not a participant');
      }
      if (req.method === 'GET' && !taskMatch[2]) {
        return send(200, { task_id: task.task_id, state: task.state, seq: task.seq,
          round: task.round, from_address: task.from_address, to_address: task.to_address });
      }
      if (req.method === 'POST' && taskMatch[2]) {
        const p = JSON.parse(body.toString('utf8'));
        if (p.actor_address !== actor) return fail(401, 'address_mismatch', 'actor != signer');
        if (transitions.has(p.transition_id)) {
          return send(200, { task_id: task.task_id, state: task.state, seq: task.seq, idempotent: true });
        }
        const signPub = b64urlDecode(req.headers['x-nr-sign-pub']);
        const ok = verifyDomainSignature(signPub, 'nodereceipt.state.v2', {
          actor, task_id: task.task_id, to_state: p.to_state,
          transition_id: p.transition_id, at: p.at,
        }, p.state_sig);
        if (!ok) return fail(401, 'bad_signature', 'state signature invalid');
        const nodeStates = ['delivered', 'accepted', 'declined', 'submitted'];
        const agentStates = ['verified_pass', 'verified_failed', 'supplement_requested', 'completed', 'revoked'];
        if (nodeStates.includes(p.to_state) && actor !== task.to_address) {
          return fail(403, 'FORBIDDEN_ACTOR', 'only the node can do that');
        }
        if (agentStates.includes(p.to_state) && actor !== task.from_address) {
          return fail(403, 'FORBIDDEN_ACTOR', 'only the dispatching agent can do that');
        }
        if (p.expected_from_state && p.expected_from_state !== task.state) {
          return fail(409, 'state_conflict', `expected ${p.expected_from_state}, at ${task.state}`);
        }
        if (!LEGAL[task.state].includes(p.to_state)) {
          return fail(409, 'INVALID_TRANSITION', `${task.state} -> ${p.to_state} is not legal`);
        }
        transitions.add(p.transition_id);
        emit(task, p.to_state);
        return send(200, { task_id: task.task_id, state: task.state, seq: task.seq });
      }
    }

    // GET /v2/events (long poll, capped for tests)
    if (req.method === 'GET' && url.pathname === '/v2/events') {
      if (url.searchParams.get('address') !== actor) {
        return fail(403, 'FORBIDDEN_ACTOR', 'can only read own events');
      }
      const cursor = Number(url.searchParams.get('cursor') ?? 0);
      const timeout = Math.min(Number(url.searchParams.get('timeout_ms') ?? 0), 300);
      const deadline = Date.now() + timeout;
      for (;;) {
        const mine = events.filter((e) => e.address === actor && Number(e.cursor) > cursor);
        if (mine.length || Date.now() >= deadline) {
          return send(200, { address: actor, events: mine,
            next_cursor: mine.length ? mine[mine.length - 1].cursor : String(cursor) });
        }
        await new Promise((r) => setTimeout(r, 20));
      }
    }

    return fail(404, 'NOT_FOUND', `no route ${req.method} ${url.pathname}`);
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({
      url: `http://127.0.0.1:${server.address().port}`,
      store: { tasks, envelopes, events },
      close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }),
    }));
  });
}
