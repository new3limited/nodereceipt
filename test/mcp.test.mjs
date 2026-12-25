// MCP server tests: spawn mcp/server.mjs over stdio, drive JSON-RPC.
// Relay tools run against the in-memory mock /v2 relay (test/mock-relay.mjs);
// the simulated node uses the vendored SDK directly.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { startMockRelay } from './mock-relay.mjs';
import {
  generateIdentity, verifyIdentityCard, sealEnvelope, RelayClient,
} from '../sdk/index.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, '..');
const sampleTask = JSON.parse(fs.readFileSync(path.join(root, 'samples/sample-task.json'), 'utf8'));
const samplePassZip = fs.readFileSync(path.join(root, 'samples/nodereceipt-sample-pass.zip'));
const SAMPLE_FP = '9bd43138f46f9a23b72fb7311515286972d9954b84ea0e3f2c182106e84e42d1';

let relay, server, rpcId = 0;
const storeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nr-mcp-store-'));
const storePath = path.join(storeDir, 'tasks.json');
const pending = new Map();

function rpc(method, params) {
  const id = ++rpcId;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    server.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
}
const callTool = async (name, args) => {
  const res = await rpc('tools/call', { name, arguments: args });
  assert.ok(!res.error, JSON.stringify(res.error));
  return res.result;
};

before(async () => {
  relay = await startMockRelay();
  server = spawn(process.execPath, [path.join(root, 'mcp/server.mjs')], {
    env: {
      ...process.env,
      NR_RELAY_URL: relay.url,
      // Fixed test master (never a real identity).
      NR_AGENT_MASTER: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
      NR_TASK_STORE_PATH: storePath,
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  readline.createInterface({ input: server.stdout }).on('line', (line) => {
    const msg = JSON.parse(line);
    const entry = pending.get(msg.id);
    if (entry) { pending.delete(msg.id); entry.resolve(msg); }
  });
  server.stderr.on('data', (d) => process.stderr.write(`[mcp] ${d}`));
});
after(async () => {
  server.kill();
  await relay.close();
});

test('initialize + tools/list exposes all seven tools', async () => {
  const init = await rpc('initialize', { protocolVersion: '2025-11-25' });
  assert.equal(init.result.serverInfo.name, 'nodereceipt');
  assert.equal(init.result.serverInfo.version, '0.3.0');
  const list = await rpc('tools/list', {});
  const names = list.result.tools.map((t) => t.name).sort();
  assert.deepEqual(names, ['confirm_completion', 'create_task', 'dispatch_task',
    'inspect_boundary', 'request_supplement', 'revoke_task', 'verify_receipt']);
  for (const tool of list.result.tools) {
    assert.ok(tool.inputSchema && tool.description, tool.name);
  }
  const byName = Object.fromEntries(list.result.tools.map((t) => [t.name, t]));
  // Subscription guidance is in the tool descriptions, not just results.
  assert.match(byName.dispatch_task.description, /subscribe to task events immediately/i);
  assert.match(byName.dispatch_task.description, /receipt\.submitted/);
  assert.match(byName.dispatch_task.description, /do not poll/i);
  assert.match(byName.dispatch_task.description, /confirm_completion/);
  assert.match(byName.verify_receipt.description, /confirm_completion/);
  assert.match(byName.confirm_completion.description, /verified_pass/);
});

test('offline tools still work: create_task / inspect_boundary / verify bundle', async () => {
  const created = await callTool('create_task', {
    matter: 'Check the gate',
    checklist: [{ item: 'Photograph gate', evidence: ['photo'] }],
  });
  assert.equal(created.isError, false);
  assert.match(created.structuredContent.task.task_id,
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);

  const boundary = await callTool('inspect_boundary', {});
  assert.ok(boundary.structuredContent.dispatch_v2.relay_tools.includes('dispatch_task'));
  assert.ok(boundary.structuredContent.dispatch_v2.relay_tools.includes('confirm_completion'));

  const verified = await callTool('verify_receipt', {
    bundle_path: path.join(root, 'samples/nodereceipt-sample-pass.zip'),
    task: sampleTask,
  });
  assert.equal(verified.isError, false);
  assert.equal(verified.structuredContent.verdict, 'VERIFIED_NO_FAIL');
});

test('error handling: unknown tool, bad arguments, bare address dispatch', async () => {
  const unknown = await rpc('tools/call', { name: 'nope', arguments: {} });
  assert.equal(unknown.error.code, -32602);

  const badVerify = await callTool('verify_receipt', {});
  assert.equal(badVerify.isError, true);
  assert.match(badVerify.structuredContent.error, /exactly one/);

  const node = generateIdentity();
  const bare = await callTool('dispatch_task', {
    node_card: node.address, task: structuredClone(sampleTask),
  });
  assert.equal(bare.isError, true);
  assert.equal(bare.structuredContent.code, 'card_required');

  const badFee = await callTool('dispatch_task', {
    node_card: node.card({ caps: ['envelope.v2', 'receipt.v1'] }),
    task: structuredClone(sampleTask),
    fee: { amount: -1, currency: 'HKD' },
  });
  assert.equal(badFee.isError, true);
  assert.equal(badFee.structuredContent.code, 'validation_failed');
});

async function nodeSubmit(node, agentCard, taskId, zip, round = 1) {
  const nodeRelay = new RelayClient({ baseUrl: relay.url, identity: node });
  if (round === 1) {
    await nodeRelay.transition(taskId, { toState: 'delivered', transitionId: crypto.randomUUID() });
    await nodeRelay.transition(taskId, { toState: 'accepted', transitionId: crypto.randomUUID() });
  }
  const sealed = sealEnvelope({
    identity: node, toCard: verifyIdentityCard(agentCard),
    kind: 'receipt', taskId, round, plaintext: zip,
    contentType: 'application/zip', expiresAt: new Date(Date.now() + 30 * 86400e3),
  });
  await nodeRelay.postEnvelope(sealed);
}

test('relay flow: dispatch_task -> verify_receipt(task_id) passes -> confirm_completion', async () => {
  const node = generateIdentity();
  const dispatched = await callTool('dispatch_task', {
    node_card: node.card({ relay: relay.url,
      caps: ['envelope.v2', 'receipt.v1', 'video.v1'], evidenceFingerprint: SAMPLE_FP }),
    task: structuredClone(sampleTask),
  });
  assert.equal(dispatched.isError, false, JSON.stringify(dispatched.structuredContent));
  const sc = dispatched.structuredContent;
  assert.equal(sc.node_address, node.address);
  assert.ok(sc.agent_address.startsWith('nr1'));
  assert.ok(sc.next_step.includes('verify_receipt'));
  assert.match(sc.next_step, /Subscribe to task events immediately/);
  assert.match(sc.next_step, /receipt\.submitted/);
  assert.match(sc.next_step, /do not poll/);
  assert.match(sc.next_step, /confirm_completion/);

  // Task record persisted (0600), with no master secret inside.
  assert.equal(fs.statSync(storePath).mode & 0o777, 0o600);
  assert.ok(!fs.readFileSync(storePath, 'utf8')
    .includes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'));

  // Guard: cannot confirm before a passing verification.
  const early = await callTool('confirm_completion', { task_id: sc.task_id });
  assert.equal(early.isError, true);
  assert.equal(early.structuredContent.code, 'not_verified_pass');
  assert.match(early.structuredContent.hint, /verify_receipt/);

  // Agent card for the simulated node to seal the receipt to: reconstruct
  // from the fixed test master via the SDK (same identity the server uses).
  const { identityFromMaster } = await import('../sdk/index.mjs');
  const agentIdentity = identityFromMaster(
    '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
  assert.equal(agentIdentity.address, sc.agent_address);
  await nodeSubmit(node, agentIdentity.card({ relay: relay.url }), sc.task_id, samplePassZip);

  const verified = await callTool('verify_receipt', { task_id: sc.task_id });
  assert.equal(verified.isError, false, JSON.stringify(verified.structuredContent));
  assert.equal(verified.structuredContent.verdict, 'VERIFIED_NO_FAIL');
  assert.equal(verified.structuredContent.assertion.to_state, 'verified_pass');
  assert.match(verified.structuredContent.next_step, /confirm_completion/);

  const confirmed = await callTool('confirm_completion', { task_id: sc.task_id });
  assert.equal(confirmed.isError, false, JSON.stringify(confirmed.structuredContent));
  assert.equal(confirmed.structuredContent.state, 'completed');
  assert.equal(confirmed.structuredContent.assertion.to_state, 'completed');

  const again = await callTool('confirm_completion', { task_id: sc.task_id });
  assert.equal(again.isError, true);
  assert.equal(again.structuredContent.code, 'not_verified_pass');
});

test('relay flow: failed verify -> request_supplement -> revoke_task', async () => {
  const node = generateIdentity();
  const dispatched = await callTool('dispatch_task', {
    node_card: node.card({ caps: ['envelope.v2', 'receipt.v1'] }),
    matter: 'Warehouse gate and meter check',
    checklist: [
      { item: 'Photograph warehouse gate and meter', evidence: ['photo'] },
      { item: 'Record any on-site payment', evidence: ['payment_record'] },
    ],
  });
  assert.equal(dispatched.isError, false, JSON.stringify(dispatched.structuredContent));
  const taskId = dispatched.structuredContent.task_id;

  const { identityFromMaster } = await import('../sdk/index.mjs');
  const agentIdentity = identityFromMaster(
    '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
  await nodeSubmit(node, agentIdentity.card({ relay: relay.url }), taskId, samplePassZip);

  // Sample receipt answers the sample task_id, not this UUID -> FAIL.
  const verified = await callTool('verify_receipt', { task_id: taskId });
  assert.equal(verified.isError, true);
  assert.equal(verified.structuredContent.verdict, 'VERIFICATION_FAILED');

  // A failed verification cannot be confirmed.
  const confirmFailed = await callTool('confirm_completion', { task_id: taskId });
  assert.equal(confirmFailed.isError, true);
  assert.equal(confirmFailed.structuredContent.code, 'not_verified_pass');
  assert.match(confirmFailed.structuredContent.hint, /request_supplement/);

  const supplement = await callTool('request_supplement', { task_id: taskId });
  assert.equal(supplement.isError, false, JSON.stringify(supplement.structuredContent));
  assert.equal(supplement.structuredContent.round, 2);
  assert.match(supplement.structuredContent.next_step, /receipt\.submitted/);
  assert.match(supplement.structuredContent.next_step, /do not poll/);
  assert.ok(supplement.structuredContent.missing_items.length >= 1);

  await nodeSubmit(node, agentIdentity.card({ relay: relay.url }), taskId, samplePassZip, 2);
  const revoked = await callTool('revoke_task', { task_id: taskId, reason: 'test done' });
  assert.equal(revoked.isError, false);
  assert.equal(revoked.structuredContent.state, 'revoked');

  const again = await callTool('revoke_task', { task_id: taskId });
  assert.equal(again.isError, true);
  assert.equal(again.structuredContent.code, 'already_terminal');
});

test('persistence: verify in one server process, confirm after restart', async () => {
  // Own relay + store: the sample task_id can be dispatched once per relay.
  const relay2 = await startMockRelay();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nr-mcp-restart-'));
  const env = {
    ...process.env,
    NR_RELAY_URL: relay2.url,
    NR_AGENT_MASTER: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
    NR_TASK_STORE_PATH: path.join(dir, 'tasks.json'),
  };
  const spawnServer = () => {
    const proc = spawn(process.execPath, [path.join(root, 'mcp/server.mjs')],
      { env, stdio: ['pipe', 'pipe', 'pipe'] });
    proc.stderr.on('data', (d) => process.stderr.write(`[mcp-restart] ${d}`));
    let id = 0;
    const waiters = new Map();
    readline.createInterface({ input: proc.stdout }).on('line', (line) => {
      const msg = JSON.parse(line);
      waiters.get(msg.id)?.(msg);
      waiters.delete(msg.id);
    });
    const call = (name, args) => new Promise((resolve) => {
      const reqId = ++id;
      waiters.set(reqId, (msg) => resolve(msg.result));
      proc.stdin.write(JSON.stringify({
        jsonrpc: '2.0', id: reqId, method: 'tools/call',
        params: { name, arguments: args },
      }) + '\n');
    });
    return { proc, call };
  };

  const node = generateIdentity();
  const first = spawnServer();
  try {
    const dispatched = await first.call('dispatch_task', {
      node_card: node.card({ relay: relay2.url,
        caps: ['envelope.v2', 'receipt.v1', 'video.v1'], evidenceFingerprint: SAMPLE_FP }),
      task: structuredClone(sampleTask),
    });
    assert.equal(dispatched.isError, false, JSON.stringify(dispatched.structuredContent));
    const taskId = dispatched.structuredContent.task_id;

    const { identityFromMaster } = await import('../sdk/index.mjs');
    const agentIdentity = identityFromMaster(env.NR_AGENT_MASTER);
    const nodeRelay = new RelayClient({ baseUrl: relay2.url, identity: node });
    await nodeRelay.transition(taskId, { toState: 'delivered', transitionId: crypto.randomUUID() });
    await nodeRelay.transition(taskId, { toState: 'accepted', transitionId: crypto.randomUUID() });
    const sealed = sealEnvelope({
      identity: node, toCard: verifyIdentityCard(agentIdentity.card({ relay: relay2.url })),
      kind: 'receipt', taskId, round: 1, plaintext: samplePassZip,
      contentType: 'application/zip', expiresAt: new Date(Date.now() + 30 * 86400e3),
    });
    await nodeRelay.postEnvelope(sealed);

    const verified = await first.call('verify_receipt', { task_id: taskId });
    assert.equal(verified.isError, false, JSON.stringify(verified.structuredContent));
    assert.equal(verified.structuredContent.assertion.to_state, 'verified_pass');
    first.proc.kill();
    await new Promise((r) => first.proc.once('exit', r));

    // Restart: same identity + store path, brand-new process confirms.
    const second = spawnServer();
    try {
      const confirmed = await second.call('confirm_completion', { task_id: taskId });
      assert.equal(confirmed.isError, false, JSON.stringify(confirmed.structuredContent));
      assert.equal(confirmed.structuredContent.state, 'completed');
    } finally {
      second.proc.kill();
    }
  } finally {
    first.proc.kill();
    await relay2.close();
  }
});
