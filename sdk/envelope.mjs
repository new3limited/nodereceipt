// Envelope encryption (ECIES): ephemeral P-256 ECDH + HKDF-SHA256 +
// AES-256-GCM with header AAD + outer ECDSA signature. Protocol 定稿 §2.
// Receiver order is fixed: recompute sender address -> verify outer
// signature -> only then decrypt. A failed envelope is dropped whole.
//
// Transport forms (node app compatible):
//   small: JSON {"header": {...}, "ciphertext": "<b64url>"}
//   large (>512 KiB plaintext): binary frame
//          "NR2E" || UInt32BE headerLen || header JSON || ciphertext
import crypto from 'node:crypto';
import {
  NrError, b64urlEncode, b64urlDecode, sha256, sha256Hex, hkdfSha256,
  canonicalBytes, rfc3339, parseTime, uuidv4, generateEphemeral,
  ecdhSharedSecret, verifyDomainSignature,
} from './util.mjs';
import { addressFromPubs, validateAddress } from './identity.mjs';

export const MAX_CIPHERTEXT_BYTES = 30 * 1024 * 1024; // §6.4 hard cap
export const MAX_PLAINTEXT_BYTES = MAX_CIPHERTEXT_BYTES - 64 * 1024;
export const BINARY_FRAME_THRESHOLD = 512 * 1024; // node app: ZIP > 512 KiB
export const ENVELOPE_KINDS = ['task', 'receipt', 'state', 'event'];

function aadBytes(header) {
  return canonicalBytes({
    v: header.v, kind: header.kind, task_id: header.task_id, round: header.round,
    from: header.from, to: header.to, eph_pub: header.eph_pub,
    created_at: header.created_at, expires_at: header.expires_at,
  });
}
function deriveKey(z, ephPub, agreePub) {
  const salt = sha256(Buffer.concat([
    Buffer.from('nodereceipt.envelope.v2', 'utf8'), ephPub, agreePub,
  ]));
  return hkdfSha256(z, salt, 'nodereceipt.envelope.aes256gcm.v2', 32);
}

// Seal plaintext to a verified recipient card (verifyIdentityCard output).
// headerExtras: relay-visible extension fields merged into the header BEFORE
// signing (signature covers them), e.g. dispatch to_card / accept_by /
// execute_by / verify_by_days / allow_late_submit (relay API.md 派单扩展字段).
// Core protocol fields always win over extras with the same name.
export function sealEnvelope({
  identity, toCard, kind, taskId, round = 1, plaintext,
  contentType = 'application/json', eventType = null,
  expiresAt, createdAt = new Date(), envelopeId = uuidv4(), binary = null,
  headerExtras = null,
}) {
  if (!ENVELOPE_KINDS.includes(kind)) {
    throw new NrError('bad_kind', `envelope kind must be one of ${ENVELOPE_KINDS.join('/')}`);
  }
  if (!Buffer.isBuffer(plaintext)) plaintext = Buffer.from(plaintext);
  if (plaintext.length > MAX_PLAINTEXT_BYTES) {
    throw new NrError('envelope_too_large',
      `plaintext ${plaintext.length} bytes exceeds the 30 MiB envelope cap`,
      'Compress the evidence (shorter/lower-bitrate video) or split the capture; do not retry as-is.');
  }
  const to = validateAddress(toCard.address);
  const eph = generateEphemeral();
  const z = ecdhSharedSecret(eph.scalar, toCard.agreePub);
  const key = deriveKey(z, eph.pub, toCard.agreePub);
  const nonce = crypto.randomBytes(12);
  const header = {
    ...(headerExtras ?? {}),
    v: 2,
    envelope_id: envelopeId,
    kind,
    task_id: taskId,
    round,
    from: identity.address,
    to,
    from_card: {
      sign_pub: b64urlEncode(identity.signPub),
      agree_pub: b64urlEncode(identity.agreePub),
    },
    eph_pub: b64urlEncode(eph.pub),
    nonce: b64urlEncode(nonce),
    content_type: contentType,
    ciphertext_sha256: '',
    ciphertext_size: 0,
    created_at: rfc3339(createdAt),
    expires_at: rfc3339(expiresAt),
  };
  if (eventType) header.event_type = eventType;
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aadBytes(header));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const ciphertext = Buffer.concat([ct, cipher.getAuthTag()]); // ct || tag (§2.2)
  header.ciphertext_sha256 = sha256Hex(ciphertext);
  header.ciphertext_size = ciphertext.length;
  header.sig = identity.sign('nodereceipt.envelope.v2', header);
  const useBinary = binary ?? (plaintext.length > BINARY_FRAME_THRESHOLD);
  return { header, ciphertext, transport: encodeTransport(header, ciphertext, useBinary) };
}

export function encodeTransport(header, ciphertext, binary) {
  if (binary) {
    const headerJson = canonicalBytes(header);
    const len = Buffer.alloc(4);
    len.writeUInt32BE(headerJson.length, 0);
    return Buffer.concat([Buffer.from('NR2E', 'utf8'), len, headerJson, ciphertext]);
  }
  return canonicalBytes({ header, ciphertext: b64urlEncode(ciphertext) });
}

export function decodeTransport(transport) {
  const buf = Buffer.isBuffer(transport) ? transport : Buffer.from(transport);
  if (buf.length > 8 && buf.subarray(0, 4).toString('utf8') === 'NR2E') {
    const headerLen = buf.readUInt32BE(4);
    if (headerLen <= 0 || buf.length < 8 + headerLen) {
      throw new NrError('bad_envelope', 'malformed NR2E frame (header length)');
    }
    let header;
    try { header = JSON.parse(buf.subarray(8, 8 + headerLen).toString('utf8')); }
    catch { throw new NrError('bad_envelope', 'malformed NR2E frame (header JSON)'); }
    return { header, ciphertext: Buffer.from(buf.subarray(8 + headerLen)), binary: true };
  }
  let obj;
  try { obj = JSON.parse(buf.toString('utf8')); }
  catch { throw new NrError('bad_envelope', 'envelope transport is neither NR2E frame nor JSON'); }
  const ct = obj.ciphertext ?? obj.ciphertext_b64;
  if (!obj.header || typeof ct !== 'string') {
    throw new NrError('bad_envelope', 'JSON envelope needs {header, ciphertext}');
  }
  return { header: obj.header, ciphertext: b64urlDecode(ct, 'ciphertext'), binary: false };
}

function validateHeaderShape(header) {
  const bad = (m) => { throw new NrError('bad_envelope', `envelope header: ${m}`); };
  if (!header || typeof header !== 'object') bad('not an object');
  if (header.v !== 2) {
    throw new NrError('unsupported_version', `envelope version ${header.v} not supported (expected 2)`,
      'Ask the sender to update their app/SDK; do not try to parse it as v2.');
  }
  for (const f of ['envelope_id', 'kind', 'task_id', 'from', 'to', 'eph_pub',
    'nonce', 'content_type', 'ciphertext_sha256', 'created_at', 'expires_at', 'sig']) {
    if (typeof header[f] !== 'string' || !header[f]) bad(`missing ${f}`);
  }
  if (!ENVELOPE_KINDS.includes(header.kind)) bad(`unknown kind ${header.kind}`);
  if (!Number.isInteger(header.round) || header.round < 1) bad('round must be a positive integer');
  if (!Number.isInteger(header.ciphertext_size) || header.ciphertext_size < 0) bad('bad ciphertext_size');
  if (!header.from_card?.sign_pub || !header.from_card?.agree_pub) bad('missing from_card keys');
}

// Open an envelope addressed to `identity`. Accepts transport bytes or
// {header, ciphertext}. Mirrors the node app's clock rule (known deviation
// from §2.2, see delivery notes): future-dated >5 min is rejected, staleness
// is bounded by expires_at because a mailbox is store-and-forward.
export function openEnvelope({ identity, transport, header, ciphertext, now = new Date() }) {
  if (transport !== undefined && transport !== null) ({ header, ciphertext } = decodeTransport(transport));
  validateHeaderShape(header);
  if (!Buffer.isBuffer(ciphertext)) ciphertext = Buffer.from(ciphertext);
  if (validateAddress(header.to) !== identity.address) {
    throw new NrError('wrong_recipient', 'envelope is addressed to another identity');
  }
  // 1. Sender address must recompute from the embedded card keys.
  const fromSignPub = b64urlDecode(header.from_card.sign_pub, 'from_card.sign_pub');
  const fromAgreePub = b64urlDecode(header.from_card.agree_pub, 'from_card.agree_pub');
  if (addressFromPubs(fromSignPub, fromAgreePub) !== validateAddress(header.from)) {
    throw new NrError('address_mismatch', 'sender address does not recompute from from_card keys');
  }
  // 2. Ciphertext integrity + outer signature, BEFORE any decryption.
  if (ciphertext.length !== header.ciphertext_size ||
      sha256Hex(ciphertext) !== header.ciphertext_sha256) {
    throw new NrError('ciphertext_mismatch', 'ciphertext size/hash does not match header');
  }
  const { sig, ...unsignedHeader } = header;
  if (!verifyDomainSignature(fromSignPub, 'nodereceipt.envelope.v2', unsignedHeader, sig)) {
    throw new NrError('bad_signature', 'outer envelope signature does not verify');
  }
  // 3. Clock window.
  const created = parseTime(header.created_at);
  const expires = parseTime(header.expires_at);
  if (!created || !expires) throw new NrError('bad_envelope', 'unparseable created_at/expires_at');
  if (created.getTime() - now.getTime() > 5 * 60 * 1000) {
    throw new NrError('timestamp_out_of_window',
      `envelope created_at ${header.created_at} is more than 5 minutes in the future; check clock sync`);
  }
  if (now > expires) throw new NrError('expired', `envelope expired at ${header.expires_at}`);
  // 4. ECDH + AES-GCM open with AAD.
  if (ciphertext.length <= 16) throw new NrError('bad_envelope', 'ciphertext too short');
  const ephPub = b64urlDecode(header.eph_pub, 'eph_pub');
  const nonce = b64urlDecode(header.nonce, 'nonce');
  if (nonce.length !== 12) throw new NrError('bad_envelope', 'nonce must be 12 bytes');
  const z = ecdhSharedSecret(identity.agreeScalar, ephPub);
  const key = deriveKey(z, ephPub, identity.agreePub);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(aadBytes(header));
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  let plaintext;
  try {
    plaintext = Buffer.concat([
      decipher.update(ciphertext.subarray(0, ciphertext.length - 16)),
      decipher.final(),
    ]);
  } catch {
    throw new NrError('decrypt_failed', 'AES-GCM decryption/tag verification failed');
  }
  return { header, plaintext, fromSignPub, fromAgreePub };
}

// ---- plaintext builders (protocol §2.5) ----

// Task plaintext padded to a 4 KiB multiple so relay-visible length does
// not leak checklist size (§2.2).
export function buildTaskPlaintext({ task, dispatch, round = 1 }) {
  const build = (pad) => canonicalBytes({
    kind: 'task', task_id: task.task_id, round, task, dispatch, pad,
  });
  const base = build('');
  const remainder = base.length % 4096;
  if (remainder === 0) return base;
  const padLength = 4096 - remainder;
  const pad = b64urlEncode(crypto.randomBytes(padLength)).slice(0, padLength);
  return build(pad);
}
export function parseTaskPlaintext(plaintext) {
  const obj = JSON.parse(Buffer.from(plaintext).toString('utf8'));
  if (obj.kind !== 'task' || !obj.task) throw new NrError('bad_plaintext', 'not a task plaintext');
  return obj;
}

// State plaintext, also signed in-band with the state domain so the
// assertion survives outside the envelope (node app compatible).
export function buildStatePlaintext({
  identity, taskId, transitionId = uuidv4(), fromState, toState,
  round = 1, detail = {}, at = new Date(),
}) {
  const body = {
    kind: 'state', task_id: taskId, transition_id: transitionId,
    from_state: fromState, to_state: toState, round,
    actor: identity.address, at: rfc3339(at), detail,
  };
  body.sig = identity.sign('nodereceipt.state.v2', body);
  return { plaintext: canonicalBytes(body), body, transitionId };
}
export function parseStatePlaintext(plaintext, expectedSignPub = null) {
  const obj = JSON.parse(Buffer.from(plaintext).toString('utf8'));
  if (obj.kind !== 'state') throw new NrError('bad_plaintext', 'not a state plaintext');
  if (expectedSignPub) {
    const { sig, ...unsigned } = obj;
    if (!sig || !verifyDomainSignature(expectedSignPub, 'nodereceipt.state.v2', unsigned, sig)) {
      throw new NrError('bad_signature', 'in-band state signature does not verify');
    }
  }
  return obj;
}
