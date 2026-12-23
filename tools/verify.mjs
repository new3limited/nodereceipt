#!/usr/bin/env node
// NodeReceipt offline bundle verifier (reference implementation, no dependencies).
// Usage: node verify.mjs <bundle.zip | receipt.json> [--task task.json]
// Exit code 0 = no FAIL checks; 1 = at least one FAIL; 2 = unreadable input.
// A FAIL is never offset by PASS items. Optional proofs report NOT_PROVIDED.
import fs from 'node:fs';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export function canonicalize(v) {
  if (Array.isArray(v)) return v.map(canonicalize);
  if (v && typeof v === 'object') {
    const o = {};
    for (const k of Object.keys(v).sort()) o[k] = canonicalize(v[k]);
    return o;
  }
  return v;
}
export const canonicalBytes = (domain, payload) =>
  Buffer.from(JSON.stringify(canonicalize({ domain, payload })), 'utf8');
export const sha256hex = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

export function readZip(buf) {
  // Minimal central-directory ZIP reader (stored + deflate), path-traversal safe.
  const files = {};
  let eocd = -1;
  for (let i = buf.length - 22; i >= 0; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('not a ZIP file');
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) throw new Error('bad central directory');
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const localOff = buf.readUInt32LE(off + 42);
    const name = buf.toString('utf8', off + 46, off + 46 + nameLen);
    if (name.startsWith('/') || name.split('/').includes('..')) throw new Error(`unsafe path: ${name}`);
    const lNameLen = buf.readUInt16LE(localOff + 26);
    const lExtraLen = buf.readUInt16LE(localOff + 28);
    const dataStart = localOff + 30 + lNameLen + lExtraLen;
    const comp = buf.subarray(dataStart, dataStart + compSize);
    files[name] = method === 0 ? Buffer.from(comp)
      : method === 8 ? zlib.inflateRawSync(comp)
      : (() => { throw new Error(`unsupported ZIP method ${method}`); })();
    off += 46 + nameLen + extraLen + commentLen;
  }
  return files;
}

export function verifyBundle(receipt, fileProvider, task = null) {
  const checks = [];
  const add = (status, name, detail = '') => checks.push({ status, name, detail });
  const required = ['schema_version', 'receipt_id', 'device', 'evidence',
    'evidence_manifest', 'evidence_manifest_sha256', 'human_receipt', 'seal', 'optional_proofs'];
  const absent = required.filter((k) => !(k in receipt));
  add(absent.length ? 'FAIL' : 'PASS', 'required top-level fields', absent.join(','));

  let pub = null;
  try {
    const spki = Buffer.from(receipt.device.public_key_spki_base64, 'base64');
    pub = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
    add(sha256hex(spki) === receipt.device.public_key_fingerprint_sha256 ? 'PASS' : 'FAIL',
      'public key fingerprint');
  } catch { add('FAIL', 'public key parses'); }

  const verifySig = (sig, domain, payload) => {
    try {
      if (!pub || sig.algorithm !== 'ES256' || sig.encoding !== 'base64-raw-r||s') return false;
      const raw = Buffer.from(sig.value, 'base64');
      if (raw.length !== 64) return false;
      return crypto.verify('sha256', canonicalBytes(domain, payload),
        { key: pub, dsaEncoding: 'ieee-p1363' }, raw);
    } catch { return false; }
  };

  const items = receipt.evidence ?? [];
  add(items.length ? 'PASS' : 'FAIL', 'evidence list non-empty', `${items.length} item(s)`);
  const ids = items.map((i) => i.evidence_id);
  add(new Set(ids).size === ids.length ? 'PASS' : 'FAIL', 'evidence IDs unique');

  for (const item of items) {
    const label = `${item.evidence_id} ${item.type}`;
    const filesToCheck = [];
    if (item.file) filesToCheck.push(['file', item.file]);
    const lidar = item.sensors?.lidar_depth;
    if (lidar?.status === 'provided') filesToCheck.push(['LiDAR depth file', lidar]);
    else if (item.type === 'photo') add('NOT_PROVIDED', `${label}: LiDAR depth`, lidar?.reason ?? 'absent');
    if (!item.file) add('NOT_PROVIDED', `${label}: evidence file`, 'record-only evidence');
    for (const [kind, f] of filesToCheck) {
      const bytes = fileProvider(f.path);
      if (!bytes) { add('FAIL', `${label}: ${kind} present`, f.path); continue; }
      add(bytes.length === f.size_bytes ? 'PASS' : 'FAIL', `${label}: ${kind} size`);
      add(sha256hex(bytes) === f.sha256 ? 'PASS' : 'FAIL', `${label}: ${kind} SHA-256`);
    }
    const gps = item.sensors?.gps;
    if (gps?.status === 'provided') add('PASS', `${label}: GPS snapshot present`,
      'device-reported; no target-coordinate rule in v1');
    else if (gps) add('NOT_PROVIDED', `${label}: GPS`, gps.reason ?? '');

    const { attestation, ...core } = item;
    const payloadSha = sha256hex(canonicalBytes('nodereceipt.evidence-attestation.v1', core));
    add(payloadSha === attestation?.payload_sha256 ? 'PASS' : 'FAIL', `${label}: attestation payload hash`);
    add(verifySig(attestation?.signature ?? {}, 'nodereceipt.evidence-attestation.v1', core)
      ? 'PASS' : 'FAIL', `${label}: attestation ES256 signature`);
  }

  const manifestSha = sha256hex(canonicalBytes('nodereceipt.evidence-manifest.v1', receipt.evidence_manifest));
  add(manifestSha === receipt.evidence_manifest_sha256 ? 'PASS' : 'FAIL', 'evidence manifest hash');
  add(receipt.human_receipt?.evidence_manifest_sha256 === receipt.evidence_manifest_sha256
    ? 'PASS' : 'FAIL', 'human receipt binds manifest');
  add(Array.isArray(receipt.human_receipt?.not_checked) && receipt.human_receipt.not_checked.length
    ? 'PASS' : 'FAIL', 'not_checked non-empty');
  add(verifySig(receipt.seal?.signature ?? {}, 'nodereceipt.human-seal.v1', receipt.human_receipt)
    ? 'PASS' : 'FAIL', 'seal ES256 signature');

  if (receipt.task || receipt.human_receipt?.task) {
    add(JSON.stringify(canonicalize(receipt.task)) ===
        JSON.stringify(canonicalize(receipt.human_receipt?.task)) ? 'PASS' : 'FAIL',
      'task binding mirror matches sealed copy', receipt.task?.task_id ?? '');
  } else add('NOT_PROVIDED', 'task binding', 'receipt does not answer a task.json');

  if (task) {
    add(receipt.task?.task_id === task.task_id ? 'PASS' : 'FAIL',
      'receipt task_id matches dispatched task', task.task_id ?? '');
  }
  for (const [k, v] of Object.entries(receipt.optional_proofs ?? {})) {
    add(v?.status === 'provided' ? 'PASS' : 'NOT_PROVIDED', `optional proof: ${k}`);
  }
  const ok = !checks.some((c) => c.status === 'FAIL');
  return { ok, checks,
    counts: { PASS: checks.filter(c => c.status === 'PASS').length,
              FAIL: checks.filter(c => c.status === 'FAIL').length,
              NOT_PROVIDED: checks.filter(c => c.status === 'NOT_PROVIDED').length } };
}

// Load a bundle from raw bytes: ZIP evidence bundle or bare receipt.json.
// Returns { receipt, provider } where provider(path) -> Buffer | null.
export function loadBundle(buf, filename = '') {
  const isZip = filename.endsWith('.zip') || (buf.length > 3 && buf[0] === 0x50 && buf[1] === 0x4b);
  if (isZip) {
    const files = readZip(buf);
    const key = Object.keys(files).find((k) => k === 'receipt.json' || k.endsWith('/receipt.json'));
    if (!key) throw new Error('receipt.json not found in ZIP');
    const prefix = key.slice(0, key.length - 'receipt.json'.length);
    return { receipt: JSON.parse(files[key].toString('utf8')),
             provider: (p) => files[prefix + p] ?? files[p] ?? null };
  }
  return { receipt: JSON.parse(buf.toString('utf8')), provider: () => null };
}

import { pathToFileURL } from 'node:url';
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const input = args[0];
  const taskIdx = args.indexOf('--task');
  if (!input) { console.error('usage: node verify.mjs <bundle.zip|receipt.json> [--task task.json]'); process.exit(2); }
  try {
    const buf = fs.readFileSync(input);
    const { receipt, provider } = loadBundle(buf, input);
    const task = taskIdx >= 0 ? JSON.parse(fs.readFileSync(args[taskIdx + 1], 'utf8')) : null;
    const report = verifyBundle(receipt, provider, task);
    for (const c of report.checks) console.log(`${c.status.padEnd(12)} ${c.name}${c.detail ? ' — ' + c.detail : ''}`);
    console.log(`\n${report.ok ? 'VERIFIED (no FAIL)' : 'VERIFICATION_FAILED'} ` +
      `PASS=${report.counts.PASS} FAIL=${report.counts.FAIL} NOT_PROVIDED=${report.counts.NOT_PROVIDED}`);
    process.exit(report.ok ? 0 : 1);
  } catch (e) { console.error('error:', e.message); process.exit(2); }
}
