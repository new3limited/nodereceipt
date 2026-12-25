// Identity: master secret -> HKDF-derived id_sign / id_agree -> nr1 address,
// identity cards and device-binding declarations. Protocol 定稿 §0.1, §1, §2.6.
//
// The master secret is the only thing to back up. It never leaves this
// process except through an explicit export the caller asked for; the relay
// and the node only ever see public keys, the address and signatures.
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  NrError, b64urlEncode, b64urlDecode, sha256, hkdfSha256, bech32mEncode,
  bech32mDecode, publicFromScalar, privateKeyFromScalar, decompressPoint,
  signDomain, verifyDomainSignature, canonicalBytes, rfc3339, P256_N,
} from './util.mjs';

export const ADDRESS_HRP = 'nr';
export const ADDRESS_VERSION = 0x02;
const IDENTITY_SALT = 'nodereceipt.identity.v2';
const SIGN_INFO = 'nodereceipt.identity.sign.v2';
const AGREE_INFO = 'nodereceipt.identity.agree.v2';

function deriveScalar(master, info) {
  const okm = hkdfSha256(master, IDENTITY_SALT, info, 48);
  const scalar = (BigInt('0x' + okm.toString('hex')) % (P256_N - 1n)) + 1n;
  return Buffer.from(scalar.toString(16).padStart(64, '0'), 'hex');
}

export function addressFromPubs(signPub, agreePub) {
  const digest = sha256(Buffer.concat([
    Buffer.from('nodereceipt.address.v2', 'utf8'),
    Buffer.from(signPub), Buffer.from(agreePub),
  ]));
  const payload = Buffer.concat([Buffer.from([ADDRESS_VERSION]), digest.subarray(0, 20)]);
  return bech32mEncode(ADDRESS_HRP, payload);
}

// Normalise (strip spaces, lowercase) and validate checksum + version byte.
// Returns the canonical address or throws — never tries to "fix" a typo.
export function validateAddress(input) {
  if (typeof input !== 'string') {
    throw new NrError('bad_address', 'address must be a string',
      'Ask the node for its identity card link/QR; a bare address alone cannot receive dispatches.');
  }
  const normalized = input.replace(/\s+/g, '').toLowerCase();
  const decoded = bech32mDecode(normalized);
  if (!decoded || decoded.hrp !== ADDRESS_HRP || decoded.payload.length !== 21 ||
      decoded.payload[0] !== ADDRESS_VERSION || normalized.length !== 43) {
    throw new NrError('bad_address',
      `invalid nr1 address (checksum or version mismatch): ${input}`,
      'The address is incomplete or mistyped. Re-copy the full 43-character address or, better, the identity card link.');
  }
  return normalized;
}
export const isValidAddress = (input) => {
  try { validateAddress(input); return true; } catch { return false; }
};

export class Identity {
  // master: 32-byte Buffer. Prefer generateIdentity() / identityFromMaster().
  constructor(master) {
    if (!Buffer.isBuffer(master) || master.length !== 32) {
      throw new NrError('bad_master', 'master secret must be 32 bytes');
    }
    this._master = Buffer.from(master);
    this.signScalar = deriveScalar(master, SIGN_INFO);
    this.agreeScalar = deriveScalar(master, AGREE_INFO);
    this.signPub = publicFromScalar(this.signScalar);
    this.agreePub = publicFromScalar(this.agreeScalar);
    this.address = addressFromPubs(this.signPub, this.agreePub);
    this._signKey = privateKeyFromScalar(this.signScalar, this.signPub);
  }

  // Explicit export only. Whoever holds this controls the address.
  exportMasterHex() { return this._master.toString('hex'); }
  exportMasterB64url() { return b64urlEncode(this._master); }

  sign(domain, payload) { return signDomain(this._signKey, domain, payload); }

  // Identity card (§1.3). evidenceFingerprint + binding are optional (§2.6);
  // agents normally omit them, nodes include them.
  card({ relay = null, caps = ['envelope.v2', 'receipt.v1'], evidenceFingerprint = null } = {}) {
    const card = {
      v: 2,
      address: this.address,
      sign_pub: b64urlEncode(this.signPub),
      agree_pub: b64urlEncode(this.agreePub),
      caps: [...caps],
    };
    if (relay) card.relay = relay;
    if (evidenceFingerprint) {
      const binding = this.deviceBinding(evidenceFingerprint);
      card.evidence_key_fingerprint_sha256 = evidenceFingerprint;
      card.binding_bound_at = binding.bound_at;
      card.binding_sig = binding.binding_sig;
    }
    return card;
  }

  shareLink(opts = {}) {
    const data = canonicalBytes(this.card(opts));
    return `https://nodereceipt.com/id#${b64urlEncode(data)}`;
  }

  // §2.6: bind a Secure-Enclave evidence-key fingerprint to this address.
  deviceBinding(evidenceFingerprint, boundAt = rfc3339()) {
    if (!/^[0-9a-f]{64}$/.test(evidenceFingerprint ?? '')) {
      throw new NrError('bad_fingerprint', 'evidence_key_fingerprint_sha256 must be 64 lowercase hex chars');
    }
    const payload = {
      address: this.address,
      evidence_key_fingerprint_sha256: evidenceFingerprint,
      bound_at: boundAt,
    };
    return { ...payload, binding_sig: this.sign('nodereceipt.device-binding.v2', payload) };
  }
}

export function generateIdentity() {
  return new Identity(crypto.randomBytes(32));
}

// Import from 32 raw bytes, 64-char hex, or base64url (43 chars).
export function identityFromMaster(master) {
  if (Buffer.isBuffer(master) || master instanceof Uint8Array) return new Identity(Buffer.from(master));
  if (typeof master === 'string') {
    const s = master.trim();
    if (/^[0-9a-fA-F]{64}$/.test(s)) return new Identity(Buffer.from(s, 'hex'));
    return new Identity(b64urlDecode(s, 'master'));
  }
  throw new NrError('bad_master', 'master must be 32 bytes, hex, or base64url');
}

// Local key file (0600). Plain JSON holding the master — the file IS the
// identity; treat it like a wallet key. Refuses to overwrite by default.
export function saveIdentityFile(identity, path, { overwrite = false } = {}) {
  if (!overwrite && fs.existsSync(path)) {
    throw new NrError('identity_file_exists', `refusing to overwrite ${path}`,
      'Pass overwrite:true only if you are sure the old identity is backed up elsewhere.');
  }
  const body = JSON.stringify({
    format: 'nodereceipt-agent-identity', v: 2,
    address: identity.address, master_b64url: identity.exportMasterB64url(),
    created_at: rfc3339(),
  }, null, 2);
  fs.writeFileSync(path, body, { mode: 0o600 });
  fs.chmodSync(path, 0o600);
  return path;
}
export function loadIdentityFile(path) {
  const data = JSON.parse(fs.readFileSync(path, 'utf8'));
  if (data.format !== 'nodereceipt-agent-identity' || !data.master_b64url) {
    throw new NrError('bad_identity_file', `${path} is not a nodereceipt-agent-identity file`);
  }
  const identity = identityFromMaster(data.master_b64url);
  if (data.address && data.address !== identity.address) {
    throw new NrError('bad_identity_file', 'identity file address does not match its master secret');
  }
  return identity;
}

// Verify an identity card (§1.3 self-verification + §2.6 binding). Returns a
// normalised card {address, signPub, agreePub, caps, relay,
// evidenceFingerprint, bindingVerified}. Throws on any mismatch — a card
// that fails is dropped whole, never partially trusted.
export function verifyIdentityCard(card) {
  if (!card || typeof card !== 'object' || Array.isArray(card)) {
    throw new NrError('bad_card', 'identity card must be a JSON object',
      'Ask the node to re-share its identity card link/QR from the NodeReceipt app.');
  }
  if (card.v !== 2) {
    throw new NrError('unsupported_version', `identity card version ${card.v} is not supported (expected 2)`,
      'Ask the node to update the NodeReceipt app and re-share its card.');
  }
  const address = validateAddress(card.address);
  const signPub = b64urlDecode(card.sign_pub ?? '', 'sign_pub');
  const agreePub = b64urlDecode(card.agree_pub ?? '', 'agree_pub');
  decompressPoint(signPub);
  decompressPoint(agreePub);
  const recomputed = addressFromPubs(signPub, agreePub);
  if (recomputed !== address) {
    throw new NrError('address_mismatch',
      `identity card keys derive ${recomputed}, not the claimed ${address}`,
      'Do not dispatch: this card is corrupted or forged. Ask the node to re-share its card.');
  }
  const caps = Array.isArray(card.caps) && card.caps.length ? [...card.caps] : ['envelope.v2'];
  if (!caps.every((c) => typeof c === 'string')) {
    throw new NrError('bad_card', 'card caps must be an array of strings');
  }
  let relay = null;
  if (card.relay !== undefined && card.relay !== null) {
    let url;
    try { url = new URL(card.relay); } catch {
      throw new NrError('bad_card', `card relay is not a URL: ${card.relay}`);
    }
    const isLocal = ['localhost', '127.0.0.1', '::1'].includes(url.hostname);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal)) {
      throw new NrError('bad_card', `card relay must be https (http only for localhost): ${card.relay}`);
    }
    relay = card.relay.replace(/\/+$/, '');
  }
  // Device binding: if a signature is present it MUST verify (§2.6). The
  // node app carries bound_at as binding_bound_at; without it the signature
  // cannot be checked and the card is rejected rather than downgraded.
  let evidenceFingerprint = null;
  let bindingVerified = false;
  if (card.evidence_key_fingerprint_sha256 !== undefined || card.binding_sig !== undefined) {
    evidenceFingerprint = card.evidence_key_fingerprint_sha256 ?? null;
    if (!/^[0-9a-f]{64}$/.test(evidenceFingerprint ?? '')) {
      throw new NrError('bad_card', 'evidence_key_fingerprint_sha256 must be 64 lowercase hex chars');
    }
    if (card.binding_sig !== undefined) {
      if (!card.binding_bound_at) {
        throw new NrError('bad_card',
          'card carries binding_sig without binding_bound_at; signature cannot be verified',
          'Ask the node to re-share its card from an up-to-date app version.');
      }
      const ok = verifyDomainSignature(signPub, 'nodereceipt.device-binding.v2', {
        address,
        evidence_key_fingerprint_sha256: evidenceFingerprint,
        bound_at: card.binding_bound_at,
      }, card.binding_sig);
      if (!ok) {
        throw new NrError('bad_binding',
          'device-binding signature does not verify for this card',
          'Do not dispatch: the evidence-key binding is forged or corrupted. Ask the node to re-share its card.');
      }
      bindingVerified = true;
    }
  }
  return {
    address, signPub, agreePub, caps, relay,
    evidenceFingerprint, bindingVerified,
    raw: card,
  };
}

// Parse any of: share link (fragment carries the card), bare card JSON
// (string or object), or a bare nr1 address. A bare address parses but
// cannot receive dispatches — callers must surface that, not pretend.
export function parseIdentityCard(input) {
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    // Already-verified card shape (from verifyIdentityCard) passes through.
    if (Buffer.isBuffer(input.signPub) && Buffer.isBuffer(input.agreePub)) {
      return { type: 'card', card: input };
    }
    return { type: 'card', card: verifyIdentityCard(input) };
  }
  if (typeof input !== 'string' || !input.trim()) {
    throw new NrError('bad_card', 'identity card input is empty',
      'Pass the node identity card link, its JSON, or (for display only) a bare nr1 address.');
  }
  const s = input.trim();
  if (s.startsWith('http://') || s.startsWith('https://')) {
    const hash = s.indexOf('#');
    if (hash < 0 || hash === s.length - 1) {
      throw new NrError('bad_card', 'share link carries no identity card in its fragment',
        'Ask the node to re-share the full link; the part after # is the card.');
    }
    let cardJson;
    try { cardJson = JSON.parse(b64urlDecode(s.slice(hash + 1), 'card fragment').toString('utf8')); }
    catch (e) {
      if (e instanceof NrError) throw e;
      throw new NrError('bad_card', 'share link fragment is not a valid identity card');
    }
    return { type: 'card', card: verifyIdentityCard(cardJson) };
  }
  if (s.startsWith('{')) {
    let obj;
    try { obj = JSON.parse(s); } catch {
      throw new NrError('bad_card', 'identity card JSON does not parse');
    }
    return { type: 'card', card: verifyIdentityCard(obj) };
  }
  return { type: 'address_only', address: validateAddress(s) };
}
