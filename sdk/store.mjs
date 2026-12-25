// Local task-record persistence (2.1): dispatch/verify/supplement/revoke/
// confirm records survive process restarts, so a verified_pass task can
// still be confirmed by a later process (the MCP server restarts between
// Agent sessions; in-memory records alone made confirm unreachable).
//
// What is stored: per Agent address, per task_id — the node's PUBLIC
// identity card (re-verified on load), the task object, round, last known
// state, dispatch window metadata and the last verification summary.
// What is NEVER stored: the Agent master secret or any private key (the
// identity file / secret store remains the only home for that), and the
// encrypted note_to_node (stripped before writing).
//
// File: JSON, mode 0600, directory 0700, written atomically (tmp + rename).
// Writes merge with the current file so several Agents/processes sharing
// one store path do not clobber each other's sections; within one Agent
// section the last writer wins (single-writer per identity is assumed).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { NrError, rfc3339, b64urlEncode } from './util.mjs';
import { verifyIdentityCard } from './identity.mjs';

export const TASK_STORE_FORMAT = 'nodereceipt-task-store';
export const TASK_STORE_VERSION = 1;

// Default location; NR_TASK_STORE_PATH overrides it (tests, containers,
// MCP server configuration). Explicit constructor storePath wins over both.
export function defaultTaskStorePath(env = process.env) {
  if (env.NR_TASK_STORE_PATH) return env.NR_TASK_STORE_PATH;
  return path.join(os.homedir(), '.nodereceipt', 'tasks.json');
}

// Public card JSON for a verified card object. Prefer the raw card as
// shared by the node (keeps the device-binding signature verifiable after
// reload); synthesise from the public keys when raw is absent (binding
// signature is then unavailable and bindingVerified reloads as false).
function cardToJSON(card) {
  if (card.raw && typeof card.raw === 'object') return structuredClone(card.raw);
  const json = {
    v: 2,
    address: card.address,
    sign_pub: b64urlEncode(card.signPub),
    agree_pub: b64urlEncode(card.agreePub),
    caps: [...(card.caps ?? ['envelope.v2'])],
  };
  if (card.relay) json.relay = card.relay;
  if (card.evidenceFingerprint) {
    json.evidence_key_fingerprint_sha256 = card.evidenceFingerprint;
  }
  return json;
}

export function serializeTaskRecord(rec) {
  const dispatch = rec.dispatch ? { ...rec.dispatch } : null;
  if (dispatch) delete dispatch.note_to_node; // encrypted-only content
  return {
    task_id: rec.taskId,
    node_card: cardToJSON(rec.nodeCard),
    task: rec.task ?? null,
    round: rec.round ?? 1,
    state: rec.state ?? 'dispatched',
    dispatch,
    last_verification: rec.lastVerification ?? null,
    updated_at: rfc3339(),
  };
}

export function deserializeTaskRecord(json) {
  // Re-verify the card whole (address recompute + binding signature):
  // a tampered store file must not silently re-pin a different node.
  const nodeCard = verifyIdentityCard(json.node_card);
  return {
    taskId: json.task_id,
    nodeCard,
    task: json.task ?? null,
    round: json.round ?? 1,
    state: json.state ?? 'dispatched',
    dispatch: json.dispatch ?? null,
    lastVerification: json.last_verification ?? null,
  };
}

function readStoreFile(storePath) {
  let text;
  try {
    text = fs.readFileSync(storePath, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new NrError('task_store_corrupt',
      `task store ${storePath} is not valid JSON`,
      'Move the file aside (records in it are then lost) or fix it, or construct the Agent with storePath:null for in-memory records only.');
  }
  if (data?.format !== TASK_STORE_FORMAT || data?.v !== TASK_STORE_VERSION ||
      typeof data.agents !== 'object' || data.agents === null) {
    throw new NrError('task_store_corrupt',
      `task store ${storePath} has an unrecognised format/version`,
      'Move the file aside (records in it are then lost) or construct the Agent with storePath:null for in-memory records only.');
  }
  return data;
}

// Load this Agent's records. Throws NrError on a corrupt store or a card
// that no longer verifies — loud failure beats silently forgetting tasks
// that still need verify/confirm.
export function loadTaskRecords(storePath, agentAddress) {
  const data = readStoreFile(storePath);
  const records = new Map();
  const tasks = data?.agents?.[agentAddress]?.tasks ?? {};
  for (const [taskId, json] of Object.entries(tasks)) {
    try {
      const rec = deserializeTaskRecord(json);
      if (rec.taskId !== taskId) throw new Error('task_id key mismatch');
      records.set(taskId, rec);
    } catch (e) {
      throw new NrError('task_store_corrupt',
        `task store ${storePath} record ${taskId} failed to load: ${e.message}`,
        'The stored node card no longer verifies. Move the store file aside or remove that record; do not dispatch against an unverified card.');
    }
  }
  return records;
}

// Persist this Agent's records, preserving other Agents' sections.
// Returns true on success; throws on I/O or corrupt-existing-file errors
// (callers decide whether that is fatal — see client #persist).
export function saveTaskRecords(storePath, agentAddress, records) {
  const existing = readStoreFile(storePath) ?? {
    format: TASK_STORE_FORMAT, v: TASK_STORE_VERSION, agents: {},
  };
  const tasks = {};
  for (const rec of records.values()) tasks[rec.taskId] = serializeTaskRecord(rec);
  existing.agents[agentAddress] = { tasks, updated_at: rfc3339() };
  existing.updated_at = rfc3339();

  const dir = path.dirname(storePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir,
    `.tasks.json.tmp-${process.pid}-${Math.random().toString(36).slice(2, 10)}`);
  try {
    fs.writeFileSync(tmp, JSON.stringify(existing, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, storePath);
    fs.chmodSync(storePath, 0o600); // rename keeps tmp mode; belt and braces
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch { /* already gone */ }
    throw e;
  }
  return true;
}
