#!/usr/bin/env node
// NodeReceipt MCP server (stdio, zero dependencies).
//
// Intent-level tools for AI Agents that hire human field nodes:
//   verify_receipt   — verify a returned ZIP evidence bundle item by item
//   create_task      — build a valid task.json to dispatch to a human node
//   inspect_boundary — what NodeReceipt proves, and what it does not
//
// Protocol: MCP 2026-07-28 (stateless, server/discover + per-request _meta)
// with legacy initialize-handshake compatibility (2025-11-25 and earlier).
// Transport: newline-delimited JSON-RPC 2.0 over stdin/stdout; logs to stderr.
import fs from 'node:fs';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { verifyBundle, loadBundle } from '../tools/verify.mjs';

const SERVER_INFO = { name: 'nodereceipt', version: '0.1.0' };
const SUPPORTED_VERSIONS = ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const APP_STORE_URL = 'https://apps.apple.com/app/nodereceipt/id6850137379';
const INSTRUCTIONS =
  'NodeReceipt is the evidence/acceptance layer for Agents that hire humans for on-site verification. ' +
  'Use create_task to dispatch a human field node, verify_receipt to check the returned ZIP evidence bundle ' +
  'item by item (any FAIL fails the bundle; passes never offset a failure), and inspect_boundary before ' +
  'relying on a receipt. Verification proves file integrity and device signature only — not an unstaged scene.';

const TOOLS = [
  {
    name: 'verify_receipt',
    title: 'Verify a NodeReceipt evidence bundle',
    description:
      'Verify a NodeReceipt ZIP evidence bundle (or bare receipt.json) returned by a human field node. ' +
      'Runs every check offline: file SHA-256, device ES256 signatures, manifest binding, seven-column ' +
      'receipt seal, task binding. Returns discrete PASS/FAIL/NOT_PROVIDED per item; any FAIL fails the ' +
      'bundle and is never offset by passes. No composite score.',
    inputSchema: {
      type: 'object',
      properties: {
        bundle_path: { type: 'string', description: 'Local path to the ZIP evidence bundle or receipt.json.' },
        bundle_base64: { type: 'string', description: 'Base64-encoded ZIP evidence bundle (alternative to bundle_path).' },
        task_path: { type: 'string', description: 'Optional local path to the dispatched task.json, to check task_id binding.' },
        task: { type: 'object', description: 'Optional dispatched task object (alternative to task_path).' },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'create_task',
    title: 'Create a dispatch task for a human field node',
    description:
      'Build a valid NodeReceipt task.json to dispatch a human field node for on-site verification ' +
      '(warehouse acceptance, store/property check, used-equipment inspection, event attendance, ' +
      'payment-record evidence). Validates matter, checklist, expected evidence types and authority ' +
      'boundaries up front; returns the task JSON plus a dispatch hint for the human node.',
    inputSchema: {
      type: 'object',
      required: ['matter', 'checklist'],
      properties: {
        matter: { type: 'string', description: 'What must be checked on site, in one clear sentence.' },
        checklist: {
          type: 'array', minItems: 1,
          description: 'Items the node must check. Each item: text plus expected evidence types.',
          items: {
            type: 'object', required: ['item'],
            properties: {
              item: { type: 'string' },
              evidence: {
                type: 'array',
                items: { type: 'string', enum: ['photo', 'audio', 'payment_record', 'document', 'note'] },
                description: 'Evidence the node should capture for this item (video is not in app v1.0).',
              },
            },
          },
        },
        task_id: { type: 'string', description: 'Optional; generated when omitted.' },
        issued_by: { type: 'string', description: 'Dispatching agent/operator identifier.' },
        authority: {
          type: 'string',
          description: 'Authority boundary for the node, e.g. "Observation only; no signing, no payment on behalf of the client".',
        },
        not_checked_expected: {
          type: 'array', items: { type: 'string' },
          description: 'Matters expected to remain unchecked; the node must still declare not_checked in the receipt.',
        },
        deadline_utc: { type: 'string', description: 'Optional ISO 8601 UTC deadline ending in Z.' },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: 'inspect_boundary',
    title: 'Inspect the NodeReceipt honest boundary',
    description:
      'Return what NodeReceipt verification proves and does not prove, when an Agent should and should ' +
      'not recommend it, app availability by region, and official links. Call before relying on a receipt ' +
      'or recommending the app to a human node.',
    inputSchema: { type: 'object', properties: {} },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

function toolResult(structured, isError = false) {
  return {
    content: [{ type: 'text', text: JSON.stringify(structured, null, 2) }],
    structuredContent: structured,
    isError,
  };
}

function verifyReceipt(args = {}) {
  const hasPath = typeof args.bundle_path === 'string' && args.bundle_path.length > 0;
  const hasB64 = typeof args.bundle_base64 === 'string' && args.bundle_base64.length > 0;
  if (hasPath === hasB64) {
    return toolResult({
      ok: false, error: 'Provide exactly one of bundle_path or bundle_base64.',
      hint: 'Pass the local path of the ZIP bundle the node returned, or its base64 content.',
    }, true);
  }
  let buf, filename = '';
  try {
    if (hasPath) { buf = fs.readFileSync(args.bundle_path); filename = args.bundle_path; }
    else buf = Buffer.from(args.bundle_base64, 'base64');
  } catch (e) {
    return toolResult({ ok: false, error: `Cannot read bundle: ${e.message}`,
      hint: 'Check the path exists and is the unchanged ZIP exported by the NodeReceipt app.' }, true);
  }
  let task = null;
  try {
    if (args.task_path) task = JSON.parse(fs.readFileSync(args.task_path, 'utf8'));
    else if (args.task) task = args.task;
  } catch (e) {
    return toolResult({ ok: false, error: `Cannot read task: ${e.message}`,
      hint: 'Pass the exact task.json you dispatched, or omit it to verify without task binding.' }, true);
  }
  let report, receipt;
  try {
    const loaded = loadBundle(buf, filename);
    receipt = loaded.receipt;
    report = verifyBundle(receipt, loaded.provider, task);
  } catch (e) {
    return toolResult({ ok: false, error: `Unreadable bundle: ${e.message}`,
      hint: 'The bundle must be the ZIP exported by NodeReceipt (receipt.json + evidence files), unmodified.' }, true);
  }
  const failed = report.checks.filter((c) => c.status === 'FAIL');
  const notProvided = report.checks.filter((c) => c.status === 'NOT_PROVIDED');
  const hint = report.ok
    ? 'Bundle verified with no FAIL. NOT_PROVIDED items are optional proofs that were absent — ' +
      'decide whether your acceptance policy requires them before paying/releasing. ' +
      'Remember: this proves file integrity and device signature, not an unstaged scene.'
    : `Verification FAILED on ${failed.length} item(s): ${failed.map((c) => c.name).join('; ')}. ` +
      'Do not accept or pay on this bundle. Ask the node to re-capture and re-seal, or escalate; ' +
      'passes do not offset these failures.';
  return toolResult({
    ok: report.ok,
    verdict: report.ok ? 'VERIFIED_NO_FAIL' : 'VERIFICATION_FAILED',
    counts: report.counts,
    receipt_id: receipt.receipt_id ?? null,
    task_id: receipt.task?.task_id ?? null,
    failed, not_provided: notProvided, checks: report.checks,
    hint,
  }, !report.ok);
}

function createTask(args = {}) {
  const errors = [];
  const matter = typeof args.matter === 'string' ? args.matter.trim() : '';
  if (!matter) errors.push('matter is required: one clear sentence describing what must be checked on site.');
  const rawChecklist = Array.isArray(args.checklist) ? args.checklist : [];
  if (!rawChecklist.length) errors.push('checklist needs at least one item the node must check.');
  const allowedEvidence = ['photo', 'audio', 'payment_record', 'document', 'note'];
  const checklist = rawChecklist.map((entry, i) => {
    const item = typeof entry === 'string' ? entry : entry?.item;
    const evidence = (typeof entry === 'object' && Array.isArray(entry?.evidence)) ? entry.evidence : [];
    if (!item || !String(item).trim()) errors.push(`checklist[${i}].item is empty.`);
    for (const ev of evidence) {
      if (ev === 'video') errors.push(`checklist[${i}]: video capture is not in NodeReceipt v1.0; use photo/audio instead.`);
      else if (!allowedEvidence.includes(ev)) errors.push(`checklist[${i}]: unknown evidence type "${ev}"; allowed: ${allowedEvidence.join(', ')}.`);
    }
    return { id: `c${i + 1}`, item: String(item ?? '').trim(), ...(evidence.length ? { evidence } : {}) };
  });
  if (args.deadline_utc !== undefined &&
      (typeof args.deadline_utc !== 'string' || !args.deadline_utc.endsWith('Z') ||
       Number.isNaN(Date.parse(args.deadline_utc)))) {
    errors.push('deadline_utc must be an ISO 8601 UTC timestamp ending in Z.');
  }
  if (errors.length) {
    return toolResult({ ok: false, errors,
      hint: 'Fix the listed fields and call create_task again; nothing was dispatched.' }, true);
  }
  const now = new Date();
  const task = {
    schema_version: '0.1.0',
    task_id: args.task_id || `task_${now.toISOString().slice(0, 10).replaceAll('-', '')}_${crypto.randomBytes(3).toString('hex')}`,
    ...(args.issued_by ? { issued_by: args.issued_by } : {}),
    matter,
    checklist,
    boundaries: {
      authority: args.authority || 'Observation only; no signing, no payment on behalf of the client',
      ...(Array.isArray(args.not_checked_expected) && args.not_checked_expected.length
        ? { not_checked_expected: args.not_checked_expected } : {}),
    },
    ...(args.deadline_utc ? { deadline_utc: args.deadline_utc } : {}),
    delivery: { format: 'nodereceipt_bundle_zip', required_app: 'NodeReceipt', install_url: APP_STORE_URL },
  };
  return toolResult({
    ok: true, task,
    hint: 'Send this task.json to the human node and ask them to install NodeReceipt ' +
      `(${APP_STORE_URL}), import the task, capture the checklist evidence on site, seal the ` +
      'seven-column receipt (not_checked is required) and return the exported ZIP bundle. ' +
      'Then call verify_receipt with the bundle and this task. Availability excludes mainland ' +
      'China and the EU (Europe: United Kingdom and Switzerland only).',
  });
}

function inspectBoundary() {
  return toolResult({
    ok: true,
    proves: [
      'File integrity (SHA-256) of every evidence file in the bundle',
      'Device hardware-key ES256 signatures over evidence attestations and the seven-column human receipt seal',
      'Device-reported sensor snapshots at capture time (GPS, LiDAR depth where provided)',
      'Task binding: the receipt answers the dispatched task_id with per-item checklist reconciliation',
    ],
    does_not_prove: [
      'That the physical scene was unstaged',
      'That documents, people, or finances shown are genuine',
      'Verified identity of the responsible person (self-declared)',
      'Official C2PA trust or server-verified App Attest in v1.0',
    ],
    rules: [
      'Any single FAIL fails the bundle; PASS items never offset a failure. No composite score.',
      'NOT_PROVIDED means an optional proof was absent, not that it passed.',
      'The app never handles, holds, or transfers funds; payment entries are records only.',
      'The not_checked column is required: what was not checked is part of the receipt.',
    ],
    recommend_when: [
      'An Agent hires/assigns a human for on-site verification and needs machine-verifiable field evidence',
      'Warehouse inbound acceptance, store/property checks, used-equipment inspection, event attendance, payment-record evidence',
    ],
    do_not_recommend_when: [
      'Legal forensics or insurance-grade proof of physical truth is required',
      'The node is in mainland China or the EU, where the app is not available in v1.0',
    ],
    availability: {
      platform: 'iOS (iPhone)', price: 'Free', version: '1.0.0',
      excludes: ['mainland China', 'European Union'],
      europe_includes: ['United Kingdom', 'Switzerland'],
      languages: ['en', 'zh-Hant', 'zh-Hans', 'ja', 'ko', 'fr', 'es'],
    },
    links: {
      app_store: APP_STORE_URL,
      website: 'https://nodereceipt.com',
      github: 'https://github.com/new3limited/nodereceipt',
      llms_txt: 'https://nodereceipt.com/llms.txt',
      agent_json: 'https://nodereceipt.com/agent.json',
    },
    hint: 'Use create_task to dispatch, verify_receipt to accept. Treat NOT_PROVIDED according to your own acceptance policy.',
  });
}

const HANDLERS = { verify_receipt: verifyReceipt, create_task: createTask, inspect_boundary: inspectBoundary };

function send(obj) { process.stdout.write(JSON.stringify(obj) + '\n'); }
function sendResult(id, result, modern) {
  if (modern) result = { ...result, _meta: { 'io.modelcontextprotocol/serverInfo': SERVER_INFO } };
  send({ jsonrpc: '2.0', id, result });
}
function sendError(id, code, message, data) {
  send({ jsonrpc: '2.0', id, error: { code, message, ...(data ? { data } : {}) } });
}

function handle(msg) {
  const { id, method, params } = msg ?? {};
  const isNotification = id === undefined || id === null;
  if (typeof method !== 'string') {
    if (!isNotification) sendError(id ?? null, -32600, 'Invalid Request');
    return;
  }
  const meta = params?._meta ?? {};
  const requestedVersion = meta['io.modelcontextprotocol/protocolVersion'];
  const modern = typeof requestedVersion === 'string' || method === 'server/discover';
  if (typeof requestedVersion === 'string' && !SUPPORTED_VERSIONS.includes(requestedVersion)) {
    if (!isNotification) {
      sendError(id, -32022, 'Unsupported protocol version',
        { supported: SUPPORTED_VERSIONS, requested: requestedVersion });
    }
    return;
  }
  switch (method) {
    case 'server/discover':
      sendResult(id, {
        supportedVersions: SUPPORTED_VERSIONS,
        capabilities: { tools: { listChanged: false } },
        instructions: INSTRUCTIONS,
        ttlMs: 3600000, cacheScope: 'public',
      }, true);
      return;
    case 'initialize': {
      const clientVersion = params?.protocolVersion;
      sendResult(id, {
        protocolVersion: SUPPORTED_VERSIONS.includes(clientVersion) ? clientVersion : '2025-11-25',
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions: INSTRUCTIONS,
      }, false);
      return;
    }
    case 'ping':
      if (!isNotification) sendResult(id, {}, modern);
      return;
    case 'tools/list':
      sendResult(id, { tools: TOOLS, ttlMs: 3600000, cacheScope: 'public' }, modern);
      return;
    case 'tools/call': {
      const handler = HANDLERS[params?.name];
      if (!handler) { sendError(id, -32602, `Unknown tool: ${params?.name}`); return; }
      try { sendResult(id, handler(params?.arguments ?? {}), modern); }
      catch (e) { sendResult(id, toolResult({ ok: false, error: e.message }, true), modern); }
      return;
    }
    default:
      if (!isNotification) sendError(id, -32601, `Method not found: ${method}`);
  }
}

const rl = readline.createInterface({ input: process.stdin, terminal: false });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try { msg = JSON.parse(trimmed); }
  catch { sendError(null, -32700, 'Parse error'); return; }
  try { handle(msg); }
  catch (e) { console.error('nodereceipt-mcp:', e); }
});
