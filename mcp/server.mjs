#!/usr/bin/env node
// NodeReceipt MCP server (stdio, zero dependencies).
//
// Intent-level tools for AI Agents that hire human field nodes:
//   verify_receipt     — verify a returned ZIP bundle, or pull+decrypt+verify
//                        the receipt for a dispatched task_id via the relay
//   create_task        — build a valid task.json to dispatch to a human node
//   inspect_boundary   — what NodeReceipt proves, and what it does not
//   dispatch_task      — encrypted dispatch to a node identity card (V2.0)
//   confirm_completion — verified_pass -> completed after a passing verify
//   request_supplement — ask the node to re-capture failed items (V2.0)
//   revoke_task        — revoke a dispatched task (V2.0)
//
// V2.0 relay tools use the vendored SDK in ../sdk/ (zero dependencies).
// Configure via environment: NR_RELAY_URL (required for dispatch/confirm/
// supplement/revoke and task_id verification), NR_AGENT_MASTER
// (hex/base64url master secret) or NR_AGENT_IDENTITY_FILE (0600 key file,
// created if absent), NR_TASK_STORE_PATH (task-record store; default
// ~/.nodereceipt/tasks.json). With a persistent identity, task records
// persist to that store (public cards only, never private keys), so
// verify/confirm still work after this server restarts. Without a
// master/file the Agent identity is ephemeral: its address changes on
// restart and in-flight tasks cannot be verified or confirmed afterwards.
//
// Protocol: MCP 2026-07-28 (stateless, server/discover + per-request _meta)
// with legacy initialize-handshake compatibility (2025-11-25 and earlier).
// Transport: newline-delimited JSON-RPC 2.0 over stdin/stdout; logs to stderr.
import fs from 'node:fs';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { verifyBundle, loadBundle } from '../tools/verify.mjs';
import {
  NodeReceiptAgent, generateIdentity, loadIdentityFile, saveIdentityFile,
} from '../sdk/index.mjs';

const SERVER_INFO = { name: 'nodereceipt', version: '0.3.2' };
const SUPPORTED_VERSIONS = ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const APP_STORE_URL = 'https://apps.apple.com/app/nodereceipt/id6850137379';
const INSTRUCTIONS =
  'NodeReceipt is the evidence/acceptance layer for Agents that hire humans for on-site verification. ' +
  'Use create_task to build a task, dispatch_task to send it encrypted to a node identity card over the ' +
  'V2.0 relay (needs NR_RELAY_URL configured), then subscribe to task events immediately if your host ' +
  'supports it and wait for receipt.submitted — do not poll verify_receipt repeatedly. verify_receipt ' +
  'checks the returned ZIP evidence bundle item by item (any FAIL fails the bundle; passes never offset ' +
  'a failure); after a passing verify_receipt call confirm_completion, after a failed one ' +
  'request_supplement; revoke_task cancels, and inspect_boundary before relying on a receipt. ' +
  'Verification proves file integrity and device signature only — not an unstaged scene.';

const TOOLS = [
  {
    name: 'verify_receipt',
    title: 'Verify a NodeReceipt evidence bundle',
    description:
      'Verify a NodeReceipt ZIP evidence bundle (or bare receipt.json) returned by a human field node. ' +
      'Runs every check offline: file SHA-256, device ES256 signatures, manifest binding, seven-column ' +
      'receipt seal, task binding. Returns discrete PASS/FAIL/NOT_PROVIDED per item; any FAIL fails the ' +
      'bundle and is never offset by passes. No composite score. With task_id, a pass asserts ' +
      'verified_pass to the relay/node — then call confirm_completion to complete the task; a fail ' +
      'asserts verified_failed — then request_supplement or revoke_task.',
    inputSchema: {
      type: 'object',
      properties: {
        bundle_path: { type: 'string', description: 'Local path to the ZIP evidence bundle or receipt.json.' },
        bundle_base64: { type: 'string', description: 'Base64-encoded ZIP evidence bundle (alternative to bundle_path).' },
        task_path: { type: 'string', description: 'Optional local path to the dispatched task.json, to check task_id binding.' },
        task: { type: 'object', description: 'Optional dispatched task object (alternative to task_path).' },
        task_id: { type: 'string', description: 'V2.0: pull the encrypted receipt for this dispatched task from the relay, decrypt and verify it. Alternative to bundle_path/bundle_base64; requires NR_RELAY_URL and the same Agent identity that dispatched (task records persist across server restarts with a persistent identity). Call once receipt.submitted has arrived — do not poll this repeatedly waiting for a submission.' },
        assert: { type: 'boolean', description: 'With task_id: assert the verdict to the relay/node as verified_pass/verified_failed (default true). Set false for local-only verification.' },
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
  {
    name: 'dispatch_task',
    title: 'Dispatch a task encrypted to a human node (V2.0 relay)',
    description:
      'Encrypt and dispatch a task to a human field node over the NodeReceipt V2.0 relay. ' +
      'Requires the node identity card (link or JSON from the app — a bare nr1 address cannot ' +
      'receive encrypted dispatches) and NR_RELAY_URL configured on this server. Validates the ' +
      'task, fee/deadline sanity and node capabilities before sending; nothing is sent on ' +
      'validation failure. A first-contact node must accept manually. Returns task_id and ' +
      'next_step: subscribe to task events immediately (SDK agent.subscribe) and wait for ' +
      'receipt.submitted — do not poll verify_receipt repeatedly or re-dispatch. This MCP ' +
      'server exposes no subscription tool, so without host/SDK event support, wait for the ' +
      'node/human to signal submission, then call verify_receipt once with the task_id; ' +
      'if it passes, call confirm_completion. Task records persist across server restarts ' +
      'when a persistent Agent identity is configured.',
    inputSchema: {
      type: 'object',
      required: ['node_card'],
      properties: {
        node_card: {
          description: 'Node identity card: share link string, card JSON string, or card object.',
          anyOf: [{ type: 'string' }, { type: 'object' }],
        },
        task: { type: 'object', description: 'Task object from create_task. Alternative: pass matter + checklist.' },
        matter: { type: 'string', description: 'What must be checked on site (when task is omitted).' },
        checklist: {
          type: 'array', minItems: 1,
          items: {
            type: 'object', required: ['item'],
            properties: {
              item: { type: 'string' },
              evidence: { type: 'array', items: { type: 'string', enum: ['photo', 'audio', 'video', 'payment_record', 'document', 'note'] } },
            },
          },
        },
        authority: { type: 'string', description: 'Authority boundary for the node.' },
        accept_by: { type: 'string', description: 'RFC 3339 deadline for the node to accept (1h-7d from now; default +48h).' },
        execute_by: { type: 'string', description: 'RFC 3339 deadline to submit the receipt (default accept_by + 48h).' },
        verify_by_days: { type: 'integer', description: 'Days the Agent has to verify after submission (1-30, default 7).' },
        note_to_node: { type: 'string', description: 'Encrypted note visible only to the node.' },
        fee: {
          type: 'object', description: 'Display-only fee {amount, currency}; no funds move through NodeReceipt.',
          properties: { amount: { type: 'number' }, currency: { type: 'string' } },
        },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'request_supplement',
    title: 'Request supplement capture after a failed verification (V2.0)',
    description:
      'After verify_receipt fails, ask the node to re-capture the failed items (round+1, max 5 ' +
      'supplement rounds). Failed items from the last verification are carried automatically ' +
      'unless missing_items is given. Then wait for the next receipt.submitted (subscribe to ' +
      'task events if your host supports it; do not poll), verify again, and confirm_completion ' +
      'once it passes.',
    inputSchema: {
      type: 'object',
      required: ['task_id'],
      properties: {
        task_id: { type: 'string' },
        missing_items: { type: 'array', items: { type: 'string' }, description: 'Optional explicit failed-item list.' },
        execute_by: { type: 'string', description: 'New RFC 3339 submission deadline (default +48h).' },
        note: { type: 'string' },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'confirm_completion',
    title: 'Confirm completion after a passing verification (V2.0)',
    description:
      'Complete a task whose receipt passed verify_receipt (state verified_pass -> completed, ' +
      'event task.completed; the node is notified via an encrypted state envelope). Only ' +
      'verified_pass tasks can be confirmed — any other state returns an error whose hint says ' +
      'what to do instead (verify first, request_supplement, wait for receipt.submitted, ...). ' +
      'Call this after every passing verify_receipt; settle payment per your own policy ' +
      '(NodeReceipt moves no funds). Unconfirmed verified_pass tasks auto-complete after 7 days.',
    inputSchema: {
      type: 'object',
      required: ['task_id'],
      properties: {
        task_id: { type: 'string', description: 'The task_id returned by dispatch_task, after verify_receipt passed for it.' },
        note: { type: 'string', description: 'Optional note carried encrypted to the node in the completion state envelope.' },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'revoke_task',
    title: 'Revoke a dispatched task (V2.0)',
    description:
      'Revoke a non-terminal dispatched task. Work the node already did stays visible in the ' +
      'record (revoked_after_submit); settle it per your own policy.',
    inputSchema: {
      type: 'object',
      required: ['task_id'],
      properties: {
        task_id: { type: 'string' },
        reason: { type: 'string' },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
  },
];

function toolResult(structured, isError = false) {
  return {
    content: [{ type: 'text', text: JSON.stringify(structured, null, 2) }],
    structuredContent: structured,
    isError,
  };
}

async function verifyReceipt(args = {}) {
  if (typeof args.task_id === 'string' && args.task_id.length > 0 &&
      !args.bundle_path && !args.bundle_base64) {
    const agent = getAgent();
    if (!agent) return relayNotConfigured('verify_receipt with task_id');
    try {
      const result = await agent.verify_receipt({
        task_id: args.task_id, task: args.task, assert: args.assert ?? true,
      });
      const { checks, ...rest } = result;
      return toolResult({ ...rest, checks, hint: result.next_step }, !result.ok);
    } catch (e) { return sdkError(e); }
  }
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
      'If this task was dispatched via dispatch_task, verify by task_id instead so verified_pass ' +
      'is asserted, then call confirm_completion. ' +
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
  const task = {
    schema_version: '0.1.0',
    task_id: args.task_id || crypto.randomUUID(),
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
    dispatch_v2: {
      relay_tools: ['dispatch_task', 'confirm_completion', 'request_supplement',
        'revoke_task', 'verify_receipt with task_id'],
      requires: 'NR_RELAY_URL on this MCP server; node identity card from the app ' +
        '(a bare nr1 address cannot receive encrypted dispatches)',
      encryption: 'Task and receipt travel as ECIES envelopes; the relay stores ' +
        'ciphertext plus desensitised metadata only and cannot read content.',
      identity: 'Address proves the same key, not a verified person; ' +
        'responsible-person name remains self-declared.',
      persistence: 'With a persistent Agent identity (NR_AGENT_MASTER / ' +
        'NR_AGENT_IDENTITY_FILE), task records persist in NR_TASK_STORE_PATH ' +
        '(default ~/.nodereceipt/tasks.json, 0600, public cards only — never ' +
        'private keys), so verify_receipt/confirm_completion survive server restarts.',
      waiting: 'After dispatch_task, subscribe to task events immediately if ' +
        'your host/SDK supports it and wait for receipt.submitted; do not poll ' +
        'verify_receipt repeatedly. This MCP server has no subscription tool.',
      fees: '2.0 relay is free; fee fields are display-only, no funds move.',
    },
    hint: 'Use create_task to build, dispatch_task to send encrypted, wait for receipt.submitted without polling, verify_receipt to accept, confirm_completion after a pass. Treat NOT_PROVIDED according to your own acceptance policy.',
  });
}

// ---- V2.0 relay agent (lazy singleton; task records persist via the SDK store) ----
let agentSingleton = null;
let agentWarning = null;
function getAgent() {
  if (agentSingleton) return agentSingleton;
  const relayUrl = process.env.NR_RELAY_URL;
  if (!relayUrl) return null;
  // Undefined -> SDK default (~/.nodereceipt/tasks.json for a supplied
  // identity/master; in-memory only for a generated ephemeral identity).
  const storePath = process.env.NR_TASK_STORE_PATH || undefined;
  let identity = null;
  if (process.env.NR_AGENT_MASTER) {
    agentSingleton = new NodeReceiptAgent({
      relayUrl, master: process.env.NR_AGENT_MASTER, storePath });
    return agentSingleton;
  }
  const file = process.env.NR_AGENT_IDENTITY_FILE;
  if (file) {
    try { identity = loadIdentityFile(file); }
    catch {
      identity = generateIdentity();
      saveIdentityFile(identity, file);
      console.error(`nodereceipt-mcp: created Agent identity ${identity.address} at ${file} (0600); back it up`);
    }
  } else {
    identity = generateIdentity();
    agentWarning = 'Ephemeral Agent identity (no NR_AGENT_MASTER / NR_AGENT_IDENTITY_FILE): ' +
      `address ${identity.address} changes on restart, task records are not persisted, and ` +
      'in-flight tasks cannot be verified, confirmed or revoked afterwards. ' +
      'Configure a persistent identity for real dispatches.';
    console.error('nodereceipt-mcp:', agentWarning);
  }
  agentSingleton = new NodeReceiptAgent({ relayUrl, identity, storePath });
  return agentSingleton;
}
function relayNotConfigured(tool) {
  return toolResult({
    ok: false, code: 'relay_not_configured',
    error: `${tool} needs the V2.0 relay, but NR_RELAY_URL is not set on this MCP server.`,
    hint: 'Set NR_RELAY_URL (and NR_AGENT_MASTER or NR_AGENT_IDENTITY_FILE for a persistent ' +
      'Agent identity; NR_TASK_STORE_PATH optionally relocates the task-record store) in the ' +
      'MCP server environment, then retry. Offline tools ' +
      '(create_task, verify_receipt with a bundle, inspect_boundary) work without it.',
  }, true);
}
function sdkError(e) {
  return toolResult({
    ok: false, code: e.code ?? 'sdk_error', error: e.message,
    ...(e.errors ? { errors: e.errors } : {}),
    hint: e.next_step ?? 'Check the arguments and task state, then retry.',
  }, true);
}
function withAgentWarning(result) {
  return agentWarning ? { ...result, identity_warning: agentWarning } : result;
}

const MCP_WAIT_GUIDANCE =
  'Subscribe to task events immediately if your host/SDK supports it ' +
  '(agent.subscribe) and wait on that subscription for receipt.submitted — ' +
  'do not poll verify_receipt repeatedly, do not repeatedly refresh, and do ' +
  'not re-dispatch the same task_id. This MCP server exposes no subscription ' +
  'tool: if you cannot subscribe, wait for the node/human to signal ' +
  'submission (a first-contact node must accept manually), then call ' +
  'verify_receipt once with this task_id; if it passes, call confirm_completion.';

async function dispatchTask(args = {}) {
  const agent = getAgent();
  if (!agent) return relayNotConfigured('dispatch_task');
  if (!args.node_card) {
    return toolResult({ ok: false, code: 'card_required',
      error: 'node_card is required (identity card link/JSON from the node app).',
      hint: 'Ask the node to share its identity card; a bare nr1 address cannot receive encrypted dispatches.' }, true);
  }
  let task = args.task;
  if (!task) {
    const built = createTask({
      matter: args.matter, checklist: args.checklist, authority: args.authority,
    });
    if (built.isError) return built;
    task = built.structuredContent.task;
  }
  try {
    const result = await agent.dispatch_task({
      to: args.node_card, task,
      dispatch: {
        accept_by: args.accept_by, execute_by: args.execute_by,
        verify_by_days: args.verify_by_days, note_to_node: args.note_to_node,
        fee: args.fee,
      },
    });
    const nextStep = `Dispatched. ${MCP_WAIT_GUIDANCE}`;
    return toolResult(withAgentWarning({
      ...result, next_step: nextStep, agent_address: agent.address, hint: nextStep }));
  } catch (e) { return sdkError(e); }
}

async function requestSupplement(args = {}) {
  const agent = getAgent();
  if (!agent) return relayNotConfigured('request_supplement');
  if (!args.task_id) return toolResult({ ok: false, error: 'task_id is required',
    hint: 'Pass the task_id returned by dispatch_task.' }, true);
  try {
    const result = await agent.request_supplement({
      task_id: args.task_id, missing_items: args.missing_items,
      execute_by: args.execute_by, note: args.note,
    });
    const nextStep = `Supplement requested (round ${result.round}). ${MCP_WAIT_GUIDANCE}`;
    return toolResult({ ...result, next_step: nextStep, hint: nextStep });
  } catch (e) { return sdkError(e); }
}

async function confirmCompletion(args = {}) {
  const agent = getAgent();
  if (!agent) return relayNotConfigured('confirm_completion');
  if (!args.task_id) return toolResult({ ok: false, error: 'task_id is required',
    hint: 'Pass the task_id returned by dispatch_task, after verify_receipt passed for it.' }, true);
  try {
    const result = await agent.confirm_completion({ task_id: args.task_id, note: args.note });
    return toolResult({ ...result, hint: result.next_step });
  } catch (e) { return sdkError(e); }
}

async function revokeTask(args = {}) {
  const agent = getAgent();
  if (!agent) return relayNotConfigured('revoke_task');
  if (!args.task_id) return toolResult({ ok: false, error: 'task_id is required',
    hint: 'Pass the task_id returned by dispatch_task.' }, true);
  try {
    const result = await agent.revoke_task({ task_id: args.task_id, reason: args.reason });
    return toolResult({ ...result, hint: result.next_step });
  } catch (e) { return sdkError(e); }
}

const HANDLERS = {
  verify_receipt: verifyReceipt, create_task: createTask,
  inspect_boundary: inspectBoundary, dispatch_task: dispatchTask,
  confirm_completion: confirmCompletion,
  request_supplement: requestSupplement, revoke_task: revokeTask,
};

function send(obj) { process.stdout.write(JSON.stringify(obj) + '\n'); }
function sendResult(id, result, modern) {
  if (modern) result = { ...result, _meta: { 'io.modelcontextprotocol/serverInfo': SERVER_INFO } };
  send({ jsonrpc: '2.0', id, result });
}
function sendError(id, code, message, data) {
  send({ jsonrpc: '2.0', id, error: { code, message, ...(data ? { data } : {}) } });
}

async function handle(msg) {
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
      try { sendResult(id, await handler(params?.arguments ?? {}), modern); }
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
  handle(msg).catch((e) => console.error('nodereceipt-mcp:', e));
});
