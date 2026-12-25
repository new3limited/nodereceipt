// Shared primitives: canonical JSON, base64url, bech32m, P-256 helpers.
// Zero dependencies; Node >= 18 (node:crypto). Protocol: NodeReceipt V2.0
// 定稿 §0.2 (canonical JSON + domain separation), §1 (address), §2 (envelope).
import crypto from 'node:crypto';

export class NrError extends Error {
  constructor(code, message, nextStep) {
    super(message);
    this.name = 'NrError';
    this.code = code;
    if (nextStep) this.next_step = nextStep;
  }
}

// ---------- canonical JSON (keys sorted by UTF-16 code unit, no whitespace) ----------
export function canonicalJSON(value) {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean': return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new NrError('bad_canonical', 'non-finite number in canonical JSON');
      return JSON.stringify(value);
    case 'string': return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`;
      const keys = Object.keys(value).sort();
      const parts = [];
      for (const k of keys) {
        const v = value[k];
        if (v === undefined) throw new NrError('bad_canonical', `undefined value for key ${k}`);
        parts.push(`${JSON.stringify(k)}:${canonicalJSON(v)}`);
      }
      return `{${parts.join(',')}}`;
    }
    default:
      throw new NrError('bad_canonical', `unsupported type in canonical JSON: ${typeof value}`);
  }
}
export const canonicalBytes = (value) => Buffer.from(canonicalJSON(value), 'utf8');
export const domainSigningInput = (domain, payload) => canonicalBytes({ domain, payload });

// ---------- base64url (no padding, strict) ----------
export const b64urlEncode = (bytes) => Buffer.from(bytes).toString('base64url');
export function b64urlDecode(str, what = 'value') {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) {
    throw new NrError('bad_encoding', `invalid base64url for ${what}`);
  }
  const out = Buffer.from(str, 'base64url');
  if (b64urlEncode(out) !== str) throw new NrError('bad_encoding', `non-canonical base64url for ${what}`);
  return out;
}
export const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest();
export const sha256Hex = (bytes) => sha256(bytes).toString('hex');
export const hkdfSha256 = (ikm, salt, info, length) =>
  Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, length));

// RFC 3339 UTC, second precision (protocol §0.2).
export const rfc3339 = (date = new Date()) =>
  new Date(Math.floor(date.getTime() / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
export const parseTime = (s) => {
  if (typeof s !== 'string') return null;
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : new Date(t);
};
export const uuidv4 = () => crypto.randomUUID();

// ---------- bech32m (BIP-350) ----------
const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M_CONST = 0x2bc830a3;
function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= GEN[i];
  }
  return chk;
}
const hrpExpand = (hrp) => [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0,
  ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
export function convertBits(data, from, to, pad) {
  let acc = 0, bits = 0;
  const ret = [], maxv = (1 << to) - 1;
  for (const value of data) {
    if (value < 0 || value >> from) return null;
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) { bits -= to; ret.push((acc >> bits) & maxv); }
  }
  if (pad) { if (bits) ret.push((acc << (to - bits)) & maxv); }
  else if (bits >= from || ((acc << (to - bits)) & maxv)) return null;
  return ret;
}
export function bech32mEncode(hrp, payloadBytes) {
  const data = convertBits([...payloadBytes], 8, 5, true);
  const values = [...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0];
  const polymod = bech32Polymod(values) ^ BECH32M_CONST;
  const checksum = [0, 1, 2, 3, 4, 5].map((i) => (polymod >> (5 * (5 - i))) & 31);
  return hrp + '1' + [...data, ...checksum].map((d) => BECH32_CHARSET[d]).join('');
}
export function bech32mDecode(str) {
  if (typeof str !== 'string' || str.length < 8 || str.length > 90) return null;
  if (str !== str.toLowerCase() && str !== str.toUpperCase()) return null;
  const s = str.toLowerCase();
  const pos = s.lastIndexOf('1');
  if (pos < 1 || pos + 7 > s.length) return null;
  const hrp = s.slice(0, pos);
  const dataPart = s.slice(pos + 1);
  const data = [];
  for (const c of dataPart) {
    const idx = BECH32_CHARSET.indexOf(c);
    if (idx < 0) return null;
    data.push(idx);
  }
  if (bech32Polymod([...hrpExpand(hrp), ...data]) !== BECH32M_CONST) return null;
  const payload = convertBits(data.slice(0, -6), 5, 8, false);
  if (!payload) return null;
  return { hrp, payload: Buffer.from(payload) };
}

// ---------- P-256 helpers (node:crypto; no hand-rolled curve arithmetic) ----------
const P256_P = (1n << 256n) - (1n << 224n) + (1n << 192n) + (1n << 96n) - 1n;
const P256_B = BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
export const P256_N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const mod = (a, m = P256_P) => ((a % m) + m) % m;
function modPow(base, exp, m = P256_P) {
  let r = 1n; base = mod(base, m);
  while (exp > 0n) {
    if (exp & 1n) r = (r * base) % m;
    base = (base * base) % m; exp >>= 1n;
  }
  return r;
}
const bytesToBigInt = (bytes) => BigInt('0x' + (Buffer.from(bytes).toString('hex') || '0'));
function bigIntTo32(x) {
  return Buffer.from(x.toString(16).padStart(64, '0'), 'hex');
}

// SEC1 compressed point (33B) -> {x, y} Buffers. Malformed / off-curve points throw.
const _pointCache = new Map();
export function decompressPoint(compressed) {
  const bytes = Buffer.from(compressed);
  const cacheKey = bytes.toString('hex');
  const cached = _pointCache.get(cacheKey);
  if (cached) return cached;
  if (bytes.length !== 33 || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) {
    throw new NrError('bad_public_key', 'compressed point must be 33 bytes with 0x02/0x03 prefix');
  }
  const x = bytesToBigInt(bytes.subarray(1));
  if (x >= P256_P) throw new NrError('bad_public_key', 'point x out of range');
  const y2 = mod(modPow(x, 3n) - 3n * x + P256_B);
  let y = modPow(y2, (P256_P + 1n) / 4n);
  if (mod(y * y) !== y2) throw new NrError('bad_public_key', 'point not on curve');
  if (Number(y & 1n) !== (bytes[0] & 1)) y = P256_P - y;
  const point = { x: bigIntTo32(x), y: bigIntTo32(y) };
  if (_pointCache.size > 512) _pointCache.clear();
  _pointCache.set(cacheKey, point);
  return point;
}
export function compressPoint(x, y) {
  const out = Buffer.alloc(33);
  out[0] = (y[31] & 1) ? 0x03 : 0x02;
  Buffer.from(x).copy(out, 1);
  return out;
}

export function publicKeyFromCompressed(compressed) {
  const { x, y } = decompressPoint(compressed);
  return crypto.createPublicKey({
    key: { kty: 'EC', crv: 'P-256', x: b64urlEncode(x), y: b64urlEncode(y) },
    format: 'jwk',
  });
}
export function privateKeyFromScalar(scalarBytes, compressedPub) {
  const { x, y } = decompressPoint(compressedPub);
  return crypto.createPrivateKey({
    key: {
      kty: 'EC', crv: 'P-256',
      x: b64urlEncode(x), y: b64urlEncode(y), d: b64urlEncode(scalarBytes),
    },
    format: 'jwk',
  });
}
// Scalar -> compressed public point, via OpenSSL ECDH key generation.
export function publicFromScalar(scalarBytes) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from(scalarBytes));
  return ecdh.getPublicKey(null, 'compressed');
}
// ECDH shared secret Z = x-coordinate, always 32 bytes (left-pad if OpenSSL
// returns a shorter big-endian integer).
export function ecdhSharedSecret(privateScalarBytes, peerCompressedPub) {
  decompressPoint(peerCompressedPub); // reject off-curve peer points up front
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from(privateScalarBytes));
  const z = ecdh.computeSecret(Buffer.from(peerCompressedPub));
  if (z.length === 32) return z;
  if (z.length > 32) throw new NrError('ecdh_failed', 'unexpected shared secret length');
  return Buffer.concat([Buffer.alloc(32 - z.length), z]);
}
export function generateEphemeral() {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return {
    scalar: ecdh.getPrivateKey(),
    pub: ecdh.getPublicKey(null, 'compressed'),
  };
}

// ECDSA P-256 + SHA-256, raw r||s (64B). Domain-separated canonical JSON input.
export function signDomain(privateKeyObject, domain, payload) {
  const sig = crypto.sign('sha256', domainSigningInput(domain, payload),
    { key: privateKeyObject, dsaEncoding: 'ieee-p1363' });
  return b64urlEncode(sig);
}
export function verifyDomainSignature(compressedPub, domain, payload, sigB64url) {
  try {
    const sig = b64urlDecode(sigB64url, 'signature');
    if (sig.length !== 64) return false;
    return crypto.verify('sha256', domainSigningInput(domain, payload),
      { key: publicKeyFromCompressed(compressedPub), dsaEncoding: 'ieee-p1363' }, sig);
  } catch { return false; }
}
