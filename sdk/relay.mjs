// Relay client for the /v2 API (protocol 定稿 附录 A; /v2 is authoritative
// where it differs from the skeleton relay's /v1 surface — see README).
// Auth is address-signature only: X-NR-* headers, domain
// nodereceipt.relay-auth.v2, payload {address, method, path, timestamp,
// body_sha256}. No account, no cookie, no API key.
import {
  NrError, b64urlEncode, sha256Hex, rfc3339,
} from './util.mjs';
import { decodeTransport } from './envelope.mjs';

export const RELAY_ERROR_HINTS = {
  bad_signature: 'Relay rejected the request signature. Check the Agent clock (±5 min) and that the identity file matches the address.',
  address_mismatch: 'Relay says the signing keys do not derive the claimed address. Re-check the identity card / identity file.',
  timestamp_out_of_window: 'Clock skew over 5 minutes. Sync the Agent machine clock and retry.',
  mailbox_full: 'The node mailbox is full. Wait for the node to clear tasks, or dispatch to another node; do not retry in a loop.',
  stranger_quota: 'Too many unanswered first-contact dispatches to this node. Wait for a response before sending more.',
  stranger_cooldown: 'This node declined recently; a 7-day cooldown applies to this address pair. Pick another node or wait.',
  envelope_too_large: 'Envelope exceeds the 30 MiB cap. Compress evidence and retry.',
  state_conflict: 'Task state moved under you. Fetch the task snapshot and reconcile before retrying.',
  expired: 'The envelope/task has expired. Re-dispatch if the work is still needed.',
  undeliverable: 'The relay will not deliver to this address (generic refusal; no detail is exposed). Verify the card with the node out of band.',
  rate_limited: 'Rate limited. Back off for retry_after seconds, then retry once.',
  unsupported_version: 'Relay does not support this protocol version. Check the relay URL and SDK version.',
  NOT_FOUND: 'Not found on the relay. Check the task/envelope id and that both sides use the same relay.',
  FORBIDDEN_ACTOR: 'This identity is not a participant in that task, or its role cannot make that transition.',
  INVALID_TRANSITION: 'That state transition is not legal from the current state. Fetch the task snapshot first.',
  ALREADY_EXISTS: 'Duplicate id (idempotency guard). Reuse of the same transition_id returns the first result; a new action needs a new id.',
};

export class RelayError extends NrError {
  constructor(status, code, message, body) {
    super(code || 'relay_error', message || `relay returned HTTP ${status}`,
      RELAY_ERROR_HINTS[code] ?? 'Check the relay URL and task state, then retry.');
    this.status = status;
    this.body = body;
  }
}

export class RelayClient {
  constructor({ baseUrl, identity, fetchImpl = globalThis.fetch }) {
    if (!baseUrl) throw new NrError('bad_relay', 'relay baseUrl is required');
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.identity = identity;
    this.fetch = fetchImpl;
  }

  authHeaders(method, path, bodyBytes) {
    const timestamp = rfc3339();
    const payload = {
      address: this.identity.address, method, path, timestamp,
      body_sha256: sha256Hex(bodyBytes ?? Buffer.alloc(0)),
    };
    return {
      'x-nr-address': this.identity.address,
      'x-nr-timestamp': timestamp,
      'x-nr-sign-pub': b64urlEncode(this.identity.signPub),
      'x-nr-agree-pub': b64urlEncode(this.identity.agreePub),
      'x-nr-signature': this.identity.sign('nodereceipt.relay-auth.v2', payload),
    };
  }

  async request(method, path, { body = null, contentType = 'application/json', auth = true, extraHeaders = {} } = {}) {
    const bodyBytes = body === null ? null
      : Buffer.isBuffer(body) ? body : Buffer.from(body);
    const headers = { ...(auth ? this.authHeaders(method, path, bodyBytes) : {}), ...extraHeaders };
    if (bodyBytes) headers['content-type'] = contentType;
    let res;
    try {
      res = await this.fetch(this.baseUrl + path, { method, headers, body: bodyBytes ?? undefined });
    } catch (e) {
      throw new NrError('relay_unreachable', `cannot reach relay ${this.baseUrl}: ${e.message}`,
        'Check the relay URL and network. The task was not dispatched; retrying the same call is safe.');
    }
    const buf = Buffer.from(await res.arrayBuffer());
    if (!res.ok) {
      let parsed = null;
      try { parsed = JSON.parse(buf.toString('utf8')); } catch { /* non-JSON error */ }
      const code = parsed?.error?.code ?? parsed?.code ?? null;
      const message = parsed?.error?.message ?? parsed?.message ?? buf.toString('utf8').slice(0, 200);
      throw new RelayError(res.status, code, message, parsed);
    }
    return { status: res.status, headers: res.headers, body: buf,
      json: () => JSON.parse(buf.toString('utf8')) };
  }

  async wellKnown() {
    const r = await this.request('GET', '/.well-known/nodereceipt-relay.json', { auth: false });
    return r.json();
  }

  // POST /v2/envelopes. Small envelopes inline as JSON (ciphertext_b64 and
  // ciphertext both set: appendix A does not name the field, the relay reads
  // ciphertext_b64, the node transport JSON uses ciphertext).
  // Large/binary envelopes use chunked upload (protocol §6.4, shape aligned
  // with the real relay in the 2026-12-23 end-to-end run):
  //   POST /v2/envelopes/upload-init {header, ciphertext_size,
  //     ciphertext_sha256, chunk_size, transport_size}
  //     -> {upload_id, chunk_size, part_count, parts:[{part_number, url}]}
  //   PUT each part URL with its exact slice (token URL, no relay-auth)
  //   POST /v2/envelopes/finalize {upload_id, header}
  // A legacy single {upload_url} response is still accepted. A relay
  // without upload-init (404/501) falls back to a raw octet-stream POST
  // with the header in x-nr-header (only useful within the inline cap).
  async postEnvelope({ header, ciphertext, transport }) {
    const isBinary = transport?.subarray(0, 4).toString('utf8') === 'NR2E';
    if (!isBinary && ciphertext.length <= 1024 * 1024) {
      const body = Buffer.from(JSON.stringify({
        header,
        ciphertext_b64: b64urlEncode(ciphertext),
        ciphertext: b64urlEncode(ciphertext),
      }));
      const r = await this.request('POST', '/v2/envelopes', { body });
      return r.json();
    }
    try {
      const chunkSize = 4 * 1024 * 1024; // protocol §6.4
      const init = await this.request('POST', '/v2/envelopes/upload-init', {
        body: Buffer.from(JSON.stringify({
          header,
          ciphertext_size: ciphertext.length,
          ciphertext_sha256: header.ciphertext_sha256,
          chunk_size: chunkSize,
          transport_size: transport.length,
        })),
      });
      const initBody = init.json();
      const putPart = async (url, bytes, label) => {
        // Part/presigned URL: bytes go direct, no relay-auth headers.
        const put = await this.fetch(new URL(url, this.baseUrl), {
          method: 'PUT', headers: { 'content-type': 'application/octet-stream' }, body: bytes,
        });
        if (!put.ok) {
          let code = 'upload_failed', message = `${label} upload failed`;
          try {
            const parsed = JSON.parse(Buffer.from(await put.arrayBuffer()).toString('utf8'));
            code = parsed?.error?.code ?? code;
            message = parsed?.error?.message ?? message;
          } catch { /* non-JSON error body */ }
          throw new RelayError(put.status, code, message);
        }
      };
      if (Array.isArray(initBody.parts) && initBody.parts.length) {
        const size = initBody.chunk_size ?? chunkSize;
        for (const part of [...initBody.parts].sort((a, b) => a.part_number - b.part_number)) {
          const start = (part.part_number - 1) * size;
          await putPart(part.url, transport.subarray(start, start + size),
            `part ${part.part_number}`);
        }
      } else if (initBody.upload_url) {
        await putPart(initBody.upload_url, transport, 'presigned');
      } else {
        throw new NrError('relay_error',
          'upload-init returned neither parts[] nor upload_url');
      }
      const fin = await this.request('POST', '/v2/envelopes/finalize', {
        body: Buffer.from(JSON.stringify({
          upload_id: initBody.upload_id,
          envelope_id: initBody.envelope_id ?? header.envelope_id,
          header,
        })),
      });
      return fin.json();
    } catch (e) {
      if (!(e instanceof RelayError) || ![404, 501].includes(e.status)) throw e;
      const r = await this.request('POST', '/v2/envelopes', {
        body: transport, contentType: 'application/octet-stream',
        extraHeaders: {
          'x-nr-header': Buffer.from(JSON.stringify(header)).toString('base64url'),
        },
      });
      return r.json();
    }
  }

  async mailbox(cursor = null) {
    const q = cursor ? `?cursor=${encodeURIComponent(cursor)}` : '';
    const r = await this.request('GET', `/v2/mailbox${q}`);
    return r.json();
  }

  // Returns {header, ciphertext, transport} ready for openEnvelope.
  async fetchEnvelope(envelopeId) {
    const r = await this.request('GET', `/v2/envelopes/${encodeURIComponent(envelopeId)}`);
    const ctype = r.headers.get?.('content-type') ?? '';
    if (ctype.includes('application/octet-stream')) {
      const headerB64 = r.headers.get('x-nr-header');
      const header = headerB64
        ? JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'))
        : null;
      // Two stored shapes: self-contained transport (NR2E frame or
      // {header, ciphertext} JSON posted as raw bytes by the node
      // app) vs bare ciphertext (inline JSON post, header only in
      // x-nr-header). Discriminator: bare length equals
      // header.ciphertext_size; a transport frame is always longer.
      // Treating a JSON transport as bare ciphertext broke small
      // receipt fetch (mirror of the app build 11 inbox bug).
      if (header && r.body.length === header.ciphertext_size) {
        return { header, ciphertext: r.body, transport: null };
      }
      if (r.body.subarray(0, 4).toString('utf8') === 'NR2E'
          || r.body[0] === 0x7b) { // '{' JSON transport
        const { header: frameHeader, ciphertext } = decodeTransport(r.body);
        return { header: frameHeader, ciphertext, transport: r.body };
      }
      if (!header) throw new NrError('relay_error', 'relay returned ciphertext without x-nr-header');
      return { header, ciphertext: r.body, transport: null };
    }
    const obj = r.json();
    const { header, ciphertext } = decodeTransport(
      Buffer.from(JSON.stringify(obj.envelope ?? obj)));
    return { header, ciphertext, transport: null };
  }

  async deleteEnvelope(envelopeId) {
    const r = await this.request('DELETE', `/v2/envelopes/${encodeURIComponent(envelopeId)}`);
    return r.json();
  }

  async getTask(taskId) {
    const r = await this.request('GET', `/v2/tasks/${encodeURIComponent(taskId)}`);
    return r.json();
  }

  // POST /v2/tasks/{id}/transitions with the state-domain signature over
  // {actor, task_id, to_state, transition_id, at} (state names per protocol
  // §3.2). Optional desensitised metadata the relay guards on — execute_by
  // (supplement window), round, detail.reason code — travels top-level;
  // free-text detail stays inside the encrypted state envelope only.
  async transition(taskId, {
    toState, transitionId, expectedFromState = null, at = new Date(),
    executeBy = null, round = null, reason = null,
  }) {
    const atStr = rfc3339(at);
    const stateSig = this.identity.sign('nodereceipt.state.v2', {
      actor: this.identity.address, task_id: taskId, to_state: toState,
      transition_id: transitionId, at: atStr,
    });
    const payload = {
      to_state: toState, actor_address: this.identity.address,
      transition_id: transitionId, at: atStr, state_sig: stateSig,
    };
    if (expectedFromState) payload.expected_from_state = expectedFromState;
    if (executeBy) payload.execute_by = executeBy;
    if (Number.isInteger(round)) payload.round = round;
    if (reason && /^[a-z][a-z0-9_]*$/.test(reason)) payload.detail = { reason };
    const r = await this.request('POST',
      `/v2/tasks/${encodeURIComponent(taskId)}/transitions`,
      { body: Buffer.from(JSON.stringify(payload)) });
    return r.json();
  }

  // Long-poll events (transport detail behind subscribe(); appendix A
  // subscriptions are realised as cursor long-polling, as in the skeleton).
  async events({ cursor = null, timeoutMs = 25000 } = {}) {
    const params = new URLSearchParams({
      address: this.identity.address,
      timeout_ms: String(Math.min(Math.max(timeoutMs, 0), 25000)),
    });
    if (cursor) params.set('cursor', cursor);
    const r = await this.request('GET', `/v2/events?${params}`);
    return r.json();
  }
}
