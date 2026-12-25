// Intent-level Agent actions (spec §9.1): dispatch_task, verify_receipt,
// confirm_completion, request_supplement, revoke_task — plus event
// subscription with push semantics over long-polling (§5/§9.3: the Agent
// never polls by hand). Task records persist to a local JSON store (2.1,
// src/store.mjs) so verify/confirm survive process restarts.
// Every result carries next_step: data and guidance travel on separate
// tracks, and the guidance is generated locally, never by the relay.
import fs from 'node:fs';
import { NrError, rfc3339, uuidv4, b64urlEncode } from './util.mjs';
import { defaultTaskStorePath, loadTaskRecords, saveTaskRecords } from './store.mjs';
import { parseIdentityCard, generateIdentity, identityFromMaster } from './identity.mjs';
import {
  sealEnvelope, openEnvelope, buildTaskPlaintext, buildStatePlaintext,
} from './envelope.mjs';
import { validateTask, validateDispatchWindow, validateCaps, isUuid } from './validate.mjs';
import { RelayClient } from './relay.mjs';
import { verifyReceiptZip } from './verify.mjs';

export const TERMINAL_STATES = ['completed', 'declined', 'expired', 'revoked'];
export const MAX_SUPPLEMENT_ROUNDS = 5; // protocol §3.2 #9

const EVENT_NEXT_STEP = {
  'task.delivered': 'Node decrypted the task. Wait for task.accepted or task.declined; no action needed.',
  'task.accepted': 'Node accepted. Wait for receipt.submitted before execute_by; no action needed.',
  'task.declined': 'Node declined (terminal). Dispatch to another node if the work is still needed.',
  'receipt.submitted': 'Receipt is in your mailbox. Call verify_receipt with this task_id now.',
  'verification.passed': 'You asserted pass (verified_pass). Call confirm_completion with this task_id to complete the task (settle payment per your own policy); unconfirmed tasks auto-complete after 7 days.',
  'verification.failed': 'You asserted fail. Call request_supplement with the failed items, or revoke_task.',
  'supplement.requested': 'Supplement requested. Keep waiting on the event subscription for the next receipt.submitted (round+1); do not poll.',
  'supplement.declined': 'Node refused the supplement. Accept the current receipt as-is, revoke, or let it expire.',
  'task.completed': 'Task completed (terminal). Archive the receipt ZIP and verification report.',
  'task.expired': 'Task expired (terminal). Re-dispatch with a fresh window if still needed; download any submitted receipt within 7 days.',
  'task.revoked': 'Task revoked (terminal). No further action; the record shows work already done, if any.',
};
export const nextStepForEvent = (type) =>
  EVENT_NEXT_STEP[type] ?? 'Fetch the task snapshot to reconcile state.';

export class NodeReceiptAgent {
  // relayUrl: e.g. https://relay.nodereceipt.com (or a local relay).
  // master: omit to generate a fresh identity (back it up via
  // saveIdentityFile / exportMasterHex), or pass bytes/hex/base64url.
  // storePath: task-record persistence (2.1). A string path enables it
  // explicitly; null/false disables it (in-memory only). Omitted: enabled
  // at defaultTaskStorePath() (~/.nodereceipt/tasks.json, or
  // $NR_TASK_STORE_PATH) when the identity is supplied (identity/master) —
  // a generated ephemeral identity can never recover its tasks after a
  // restart anyway, so its records are not written to disk unless a
  // storePath is given explicitly. Records hold public cards only, never
  // private keys (see store.mjs).
  constructor({ relayUrl, identity = null, master = null, fetchImpl, storePath } = {}) {
    this.identity = identity ?? (master ? identityFromMaster(master) : generateIdentity());
    this.relay = new RelayClient({ baseUrl: relayUrl, identity: this.identity, fetchImpl });
    this.relayUrl = this.relay.baseUrl;
    this.storePath = storePath === null || storePath === false ? null
      : typeof storePath === 'string' && storePath ? storePath
      : (identity || master) ? defaultTaskStorePath()
      : null;
    this.storeError = null; // last persistence failure, if any (see #persist)
    this.tasks = new Map(); // task_id -> local record (node card, task, round, last verification)
    if (this.storePath) {
      try {
        this.tasks = loadTaskRecords(this.storePath, this.address);
      } catch (e) {
        // Corrupt content is loud (never silently forget or clobber
        // records). Plain I/O errors (missing permissions, bad path)
        // defer: construction succeeds, the first action retries the
        // save and surfaces persistence_warning if it still fails.
        if (e.code === 'task_store_corrupt') throw e;
        this.storeError = e;
      }
    }
  }

  // Persist task records after a state change. A store failure must not
  // undo a relay action that already succeeded (the caller would retry and
  // double-dispatch), so failures are recorded on storeError and surfaced
  // as persistence_warning on the action result instead of throwing.
  #persist() {
    if (!this.storePath) return true;
    try {
      saveTaskRecords(this.storePath, this.address, this.tasks);
      this.storeError = null;
      return true;
    } catch (e) {
      this.storeError = e;
      return false;
    }
  }

  #persistenceWarning(persisted) {
    return persisted ? {}
      : { persistence_warning:
          `Task record could not be saved to ${this.storePath} (${this.storeError?.message}); ` +
          'it lives in this process only — verify/confirm before restarting, or fix the store path.' };
  }

  get address() { return this.identity.address; }
  card() { return this.identity.card({ relay: this.relayUrl }); }
  shareLink() { return this.identity.shareLink({ relay: this.relayUrl }); }

  #knownTask(taskId) {
    const rec = this.tasks.get(taskId);
    if (!rec) {
      throw new NrError('unknown_task',
        `task ${taskId} has no local record for this Agent identity (no pinned node card)`,
        'Use the same Agent identity that dispatched it, with task-record persistence enabled ' +
        '(storePath / ~/.nodereceipt/tasks.json), so records survive restarts; or dispatch a fresh task.');
    }
    return rec;
  }

  // dispatch_task: validate -> seal task envelope to the node card -> post.
  // `to` accepts a share link, card JSON/object, or a verified card.
  // A bare nr1 address is rejected with guidance (it cannot be encrypted to).
  async dispatch_task({ to, node_card, task, dispatch = {}, allow_self = false } = {}) {
    const parsed = parseIdentityCard(to ?? node_card);
    if (parsed.type === 'address_only') {
      throw new NrError('card_required',
        `only an address (${parsed.address}) was given; an address alone cannot receive an encrypted dispatch`,
        'Ask the node for its identity card link/QR (it carries the public keys) and pass that as `to`.');
    }
    const card = parsed.card;
    if (card.address === this.address && !allow_self) {
      throw new NrError('self_dispatch', 'refusing to dispatch to your own address',
        'Pass the node identity card, not your own. (allow_self:true exists for local loopback tests.)');
    }
    const taskObj = structuredClone(task ?? {});
    if (!taskObj.task_id) taskObj.task_id = uuidv4();
    if (!taskObj.schema_version) taskObj.schema_version = '0.1.0';
    const { warnings } = validateTask(taskObj);
    validateCaps(card, taskObj);
    const { acceptBy, executeBy, verifyByDays } = validateDispatchWindow(dispatch);
    const dispatchMeta = {
      accept_by: rfc3339(acceptBy),
      execute_by: rfc3339(executeBy),
      verify_by_days: verifyByDays,
      allow_late_submit: dispatch.allow_late_submit ?? false,
    };
    if (dispatch.note_to_node) dispatchMeta.note_to_node = dispatch.note_to_node;
    if (dispatch.fee) dispatchMeta.fee = dispatch.fee;
    const plaintext = buildTaskPlaintext({ task: taskObj, dispatch: dispatchMeta, round: 1 });
    // Envelope expiry: ciphertext retention bound, min(created+30d, ...) is
    // relay-side; the header expiry covers the execute window + grace.
    const expiresAt = new Date(Math.min(
      executeBy.getTime() + 7 * 86400e3, Date.now() + 30 * 86400e3));
    const sealed = sealEnvelope({
      identity: this.identity, toCard: card, kind: 'task',
      taskId: taskObj.task_id, round: 1, plaintext, expiresAt,
      // Relay-visible dispatch extensions (signed, desensitised metadata):
      // without these the relay falls back to its own defaults (accept_by
      // +48h, no execute_by) and never registers the node card, so a node
      // client without public-key auth headers cannot pull its mailbox.
      // Found by the 2026-12-23 end-to-end run against the real relay.
      headerExtras: {
        to_card: {
          sign_pub: b64urlEncode(card.signPub),
          agree_pub: b64urlEncode(card.agreePub),
        },
        accept_by: dispatchMeta.accept_by,
        execute_by: dispatchMeta.execute_by,
        verify_by_days: dispatchMeta.verify_by_days,
        allow_late_submit: dispatchMeta.allow_late_submit,
      },
    });
    const posted = await this.relay.postEnvelope(sealed);
    this.tasks.set(taskObj.task_id, {
      taskId: taskObj.task_id, nodeCard: card, task: taskObj,
      round: 1, state: posted.task_state ?? posted.state ?? 'dispatched',
      dispatch: dispatchMeta, lastVerification: null,
    });
    const persisted = this.#persist();
    return {
      ok: true,
      task_id: taskObj.task_id,
      envelope_id: sealed.header.envelope_id,
      state: this.tasks.get(taskObj.task_id).state,
      from_address: this.address,
      node_address: card.address,
      accept_by: dispatchMeta.accept_by,
      execute_by: dispatchMeta.execute_by,
      evidence_key_pinned: card.evidenceFingerprint,
      warnings,
      ...this.#persistenceWarning(persisted),
      next_step:
        'Dispatched. Subscribe to task events NOW (agent.subscribe({task_id})) and wait on that ' +
        'subscription for receipt.submitted — do not poll get_task, do not repeatedly refresh, and ' +
        'do not re-dispatch the same task_id. A first-contact node must accept manually ' +
        '(task.accepted / task.declined arrive on the same subscription). When receipt.submitted ' +
        'arrives, call verify_receipt with this task_id; if it passes, call confirm_completion.',
    };
  }

  // Pull + decrypt the newest receipt envelope for a task from the mailbox.
  async fetchReceipt(taskId, { node_card } = {}) {
    const rec = this.tasks.get(taskId);
    const card = node_card ? parseIdentityCard(node_card).card : rec?.nodeCard;
    const box = await this.relay.mailbox();
    const candidates = (box.envelopes ?? [])
      .filter((e) => (e.task_id === taskId) && (e.kind === 'receipt'))
      .sort((a, b) => (b.round ?? 1) - (a.round ?? 1));
    if (!candidates.length) {
      throw new NrError('no_receipt',
        `no receipt envelope for task ${taskId} in the mailbox yet`,
        'Wait for the receipt.submitted event, then call verify_receipt again. Check the task state if execute_by has passed.');
    }
    const meta = candidates[0];
    const envelopeId = meta.envelope_id;
    const fetched = await this.relay.fetchEnvelope(envelopeId);
    const opened = openEnvelope({ identity: this.identity, ...fetched });
    if (opened.header.task_id !== taskId || opened.header.kind !== 'receipt') {
      throw new NrError('envelope_mismatch', 'fetched envelope does not match the requested task/kind');
    }
    if (card && opened.header.from !== card.address) {
      throw new NrError('sender_mismatch',
        `receipt came from ${opened.header.from}, not the dispatched node ${card.address}`,
        'Do not accept this receipt. The envelope is authentic for its sender, but that sender is not your node.');
    }
    return { zip: opened.plaintext, header: opened.header, envelopeId };
  }

  // verify_receipt: (a) pull+decrypt the receipt ZIP for task_id, or verify
  // a bundle passed directly; (b) run the offline verifier item by item;
  // (c) check the evidence-key fingerprint against the pinned card binding;
  // (d) by default assert the verdict to the relay + node (state transition
  // verified_pass/verified_failed + state envelope). assert:false = local only.
  async verify_receipt({
    task_id, bundle, bundle_path, task, node_card,
    expected_evidence_fingerprint, assert = true,
  } = {}) {
    let zip, header = null, envelopeId = null;
    if (bundle || bundle_path) {
      zip = bundle ? Buffer.from(bundle) : fs.readFileSync(bundle_path);
    } else if (task_id) {
      ({ zip, header, envelopeId } = await this.fetchReceipt(task_id, { node_card }));
    } else {
      throw new NrError('bad_arguments', 'verify_receipt needs task_id (pull from relay) or bundle/bundle_path (local ZIP)',
        'Pass the task_id from dispatch_task, or the ZIP bytes/path the node returned out of band.');
    }
    const rec = task_id ? this.tasks.get(task_id) : null;
    const taskForBinding = task ?? rec?.task ?? null;
    let report;
    try {
      report = verifyReceiptZip(zip, taskForBinding);
    } catch (e) {
      throw new NrError('unreadable_bundle', `receipt bundle unreadable: ${e.message}`,
        'The decrypted payload must be the unmodified ZIP exported by the NodeReceipt app. Ask the node to re-submit.');
    }
    const pinned = expected_evidence_fingerprint ?? rec?.nodeCard?.evidenceFingerprint ?? null;
    const actual = report.evidenceKeyFingerprint;
    const keyChanged = pinned !== null && actual !== null && pinned !== actual;
    const failed = report.checks.filter((c) => c.status === 'FAIL');
    const notProvided = report.checks.filter((c) => c.status === 'NOT_PROVIDED');
    const verdict = report.ok && !keyChanged ? 'VERIFIED_NO_FAIL' : 'VERIFICATION_FAILED';
    if (rec) {
      rec.lastVerification = {
        at: rfc3339(), verdict, failed: failed.map((c) => c.name),
        round: header?.round ?? rec.round,
      };
      if (header?.round) rec.round = header.round;
    }
    let assertion = null;
    if (assert && task_id && rec) {
      const toState = verdict === 'VERIFIED_NO_FAIL' ? 'verified_pass' : 'verified_failed';
      const eventType = verdict === 'VERIFIED_NO_FAIL' ? 'verification.passed' : 'verification.failed';
      try {
        assertion = await this.#assertState(rec, {
          toState, eventType,
          detail: {
            verdict, counts: report.counts,
            failed: failed.map((c) => c.name),
            evidence_key_changed: keyChanged,
          },
        });
        rec.state = toState;
      } catch (e) {
        assertion = { ok: false, error: e.message, code: e.code ?? null,
          next_step: e.next_step ?? 'Verification stands locally; retry the assertion or reconcile task state.' };
      }
    }
    const persisted = rec ? this.#persist() : true;
    const assertedPass = assertion?.ok && assertion.to_state === 'verified_pass';
    const nextStep = keyChanged
      ? 'Evidence key differs from the pinned device binding (new device is a legitimate reason, but it must be explicit). ' +
        'Confirm the change with the node out of band before accepting; do not silently pass it, and do not call confirm_completion yet.'
      : verdict === 'VERIFIED_NO_FAIL' && assertedPass
        ? 'No FAIL and verified_pass is asserted to the relay/node. Decide NOT_PROVIDED items against ' +
          'your acceptance policy, then call confirm_completion with this task_id to complete the task ' +
          '(settle payment per your own policy). This proves file integrity + device signature, not an unstaged scene.'
        : verdict === 'VERIFIED_NO_FAIL' && rec && task_id
          ? 'No FAIL locally, but verified_pass was not asserted to the relay ' +
            (assert ? '(assertion failed; see assertion.next_step)' : '(assert:false)') +
            '. Re-run verify_receipt with assert:true (the default), then call confirm_completion. ' +
            'confirm_completion only accepts tasks in verified_pass.'
          : verdict === 'VERIFIED_NO_FAIL'
            ? 'No FAIL. Decide NOT_PROVIDED items against your acceptance policy before paying/releasing. ' +
              'This proves file integrity + device signature, not an unstaged scene. ' +
              '(Bundle-only verification: no relay task to confirm.)'
            : `FAILED on ${failed.length} item(s). Do not pay on this bundle and do not confirm completion. ` +
              'Call request_supplement (failed items are carried automatically) or revoke_task.';
    return {
      ok: verdict === 'VERIFIED_NO_FAIL',
      verdict,
      task_id: task_id ?? report.receipt?.task?.task_id ?? null,
      envelope_id: envelopeId,
      round: header?.round ?? rec?.round ?? null,
      counts: report.counts,
      failed, not_provided: notProvided, checks: report.checks,
      evidence_key: { pinned, actual, changed: keyChanged },
      assertion,
      ...this.#persistenceWarning(persisted),
      next_step: nextStep,
    };
  }

  // confirm_completion: verified_pass -> completed (event task.completed),
  // via the same relay transition + encrypted state envelope as the other
  // assertions. Only verified_pass may confirm; every other state is
  // rejected locally with the next_step that unblocks it, and nothing is
  // sent to the relay. Payment itself stays the Agent's own policy — this
  // only closes the task record (unconfirmed tasks auto-complete after
  // 7 days, protocol §3.2).
  async confirm_completion({ task_id, note } = {}) {
    const rec = this.#knownTask(task_id);
    if (rec.state !== 'verified_pass') {
      const nextStep = {
        dispatched: 'Wait on the event subscription for task.accepted, then receipt.submitted; then verify_receipt. Only a verified_pass task can be confirmed.',
        delivered: 'Wait on the event subscription for task.accepted, then receipt.submitted; then verify_receipt. Only a verified_pass task can be confirmed.',
        accepted: 'Wait on the event subscription for receipt.submitted (do not poll), then call verify_receipt. Only a verified_pass task can be confirmed.',
        submitted: 'Call verify_receipt with this task_id first; confirm_completion only accepts verified_pass.',
        verified_failed: 'Verification failed: call request_supplement (failed items are carried automatically) or revoke_task. A failed task cannot be confirmed.',
        supplement_requested: 'Wait on the event subscription for the next receipt.submitted, then verify_receipt again. Only a verified_pass task can be confirmed.',
        completed: 'Already completed (terminal). Archive the receipt ZIP and verification report; nothing to confirm.',
        declined: 'Node declined (terminal). Dispatch to another node if the work is still needed.',
        expired: 'Task expired (terminal). Re-dispatch with a fresh window if still needed.',
        revoked: 'Task revoked (terminal). Dispatch a new task if the work is still needed.',
      }[rec.state] ?? 'Call get_task to reconcile the relay state, then follow its next_step.';
      throw new NrError('not_verified_pass',
        `task ${task_id} is ${rec.state}; only verified_pass can be confirmed`, nextStep);
    }
    const detail = {
      confirmed_at: rfc3339(),
      ...(rec.lastVerification
        ? { verdict: rec.lastVerification.verdict, verified_round: rec.lastVerification.round }
        : {}),
      ...(note ? { note } : {}),
    };
    const assertion = await this.#assertState(rec, {
      toState: 'completed', eventType: 'task.completed', detail,
    });
    rec.state = 'completed';
    const persisted = this.#persist();
    return {
      ok: true, task_id, state: 'completed', assertion,
      ...this.#persistenceWarning(persisted),
      next_step:
        'Completed (terminal). Archive the receipt ZIP and verification report; ' +
        'settle payment per your own policy if not already done. No further action on this task.',
    };
  }

  // Shared: relay transition first (409 = someone else moved; do not send
  // the envelope), then the encrypted state envelope to the node.
  async #assertState(rec, { toState, eventType, detail, round, executeBy = null, metaReason = null }) {
    const transitionId = uuidv4();
    const transition = await this.relay.transition(rec.taskId, {
      toState, transitionId,
      // Desensitised metadata the relay state machine guards on; the full
      // detail (missing items, free-text reason) stays encrypted below.
      executeBy, round: round ?? rec.round, reason: metaReason,
    });
    const { plaintext } = buildStatePlaintext({
      identity: this.identity, taskId: rec.taskId, transitionId,
      fromState: rec.state ?? 'unknown', toState,
      round: round ?? rec.round, detail,
    });
    let envelopePosted = null, envelopeError = null;
    try {
      const sealed = sealEnvelope({
        identity: this.identity, toCard: rec.nodeCard, kind: 'state',
        taskId: rec.taskId, round: round ?? rec.round, plaintext,
        eventType, expiresAt: new Date(Date.now() + 30 * 86400e3),
      });
      envelopePosted = await this.relay.postEnvelope(sealed);
    } catch (e) {
      envelopeError = { code: e.code ?? null, error: e.message };
    }
    return {
      ok: true, to_state: toState, transition_id: transitionId,
      transition, envelope: envelopePosted, envelope_error: envelopeError,
      ...(envelopeError
        ? { next_step: 'Relay state moved but the node state envelope failed to post; the node will reconcile on next sync. Retry is safe with a new transition only if state has not moved.' }
        : {}),
    };
  }

  // request_supplement: after a failed verification. Failed items are
  // carried automatically from the last verify_receipt (§9.1 防呆) unless
  // missing_items is given explicitly.
  async request_supplement({ task_id, missing_items, execute_by, note } = {}) {
    const rec = this.#knownTask(task_id);
    if (rec.round > MAX_SUPPLEMENT_ROUNDS) {
      throw new NrError('supplement_limit',
        `supplement round limit reached (${MAX_SUPPLEMENT_ROUNDS} rounds)`,
        'Accept the current receipt as-is, revoke the task, or dispatch a fresh task.');
    }
    const items = missing_items ?? rec.lastVerification?.failed ?? null;
    if (!items || !items.length) {
      throw new NrError('missing_items_required',
        'no failed items on record for this task',
        'Call verify_receipt first (failed items are then carried automatically), or pass missing_items explicitly.');
    }
    const nextRound = rec.round + 1;
    const executeBy = execute_by ? new Date(execute_by)
      : new Date(Date.now() + 48 * 3600e3);
    if (Number.isNaN(executeBy.getTime()) || executeBy <= new Date()) {
      throw new NrError('bad_deadline', 'execute_by must be a future timestamp',
        'Give the node a realistic new execute_by (default: +48h).');
    }
    const detail = {
      missing_items: items, round: nextRound,
      execute_by: rfc3339(executeBy),
      ...(note ? { note } : {}),
    };
    const assertion = await this.#assertState(rec, {
      toState: 'supplement_requested', eventType: 'supplement.requested',
      detail, round: nextRound, executeBy: detail.execute_by,
    });
    rec.round = nextRound;
    rec.state = 'supplement_requested';
    const persisted = this.#persist();
    return {
      ok: true, task_id, round: nextRound, missing_items: items,
      execute_by: detail.execute_by, assertion,
      ...this.#persistenceWarning(persisted),
      next_step:
        'Supplement requested. Subscribe to task events and wait on that subscription for ' +
        'receipt.submitted at the new round — do not poll or repeatedly refresh — then ' +
        'verify_receipt again; if it passes, call confirm_completion.',
    };
  }

  async revoke_task({ task_id, reason } = {}) {
    const rec = this.#knownTask(task_id);
    if (TERMINAL_STATES.includes(rec.state)) {
      throw new NrError('already_terminal', `task is already ${rec.state} (terminal)`,
        'Nothing to revoke. Dispatch a new task if the work is still needed.');
    }
    const afterSubmit = rec.state === 'submitted' || Boolean(rec.lastVerification);
    const detail = {
      ...(reason ? { reason } : {}),
      ...(afterSubmit ? { reason: reason ?? 'revoked_after_submit' } : {}),
    };
    const assertion = await this.#assertState(rec, {
      toState: 'revoked', eventType: 'task.revoked', detail,
      // Protocol §3.2 #13: revoking after submission is marked as such in
      // the relay-visible history, even when the encrypted detail carries
      // a free-text reason.
      metaReason: afterSubmit ? 'revoked_after_submit'
        : (reason && /^[a-z][a-z0-9_]*$/.test(reason) ? reason : null),
    });
    rec.state = 'revoked';
    const persisted = this.#persist();
    return {
      ok: true, task_id, state: 'revoked', assertion,
      ...this.#persistenceWarning(persisted),
      next_step: 'Revoked (terminal). Any work the node already did remains visible in the record; settle it per your own policy.',
    };
  }

  async get_task(task_id) {
    const snapshot = await this.relay.getTask(task_id);
    const rec = this.tasks.get(task_id);
    if (rec && snapshot.state && rec.state !== snapshot.state) {
      rec.state = snapshot.state;
      this.#persist();
    }
    return {
      ok: true, task_id, snapshot,
      next_step: nextStepForEvent(
        { delivered: 'task.delivered', accepted: 'task.accepted', declined: 'task.declined',
          submitted: 'receipt.submitted', verified_pass: 'verification.passed',
          verified_failed: 'verification.failed',
          supplement_requested: 'supplement.requested', completed: 'task.completed',
          expired: 'task.expired', revoked: 'task.revoked' }[snapshot.state] ?? ''),
    };
  }

  // Event subscription with push semantics: long-poll + cursor resume +
  // seq dedupe. With task_id, the iterator ends automatically after the
  // terminal event (auto-unsubscribe, §5.3). Yields
  // {type, task_id, seq, from_state, to_state, round, at, next_step}.
  async *subscribe({ task_id = null, cursor = null, signal = null, poll_timeout_ms = 25000, empty_backoff_ms = 10000 } = {}) {
    const seen = new Set();
    let cur = cursor;
    while (!signal?.aborted) {
      const page = await this.relay.events({ cursor: cur, timeoutMs: poll_timeout_ms });
      if (page.next_cursor) cur = page.next_cursor;
      let terminalSeen = false;
      for (const ev of page.events ?? []) {
        const key = `${ev.task_id}:${ev.seq ?? ev.cursor ?? ev.event_type}`;
        if (seen.has(key)) continue;
        seen.add(key);
        if (task_id && ev.task_id !== task_id) continue;
        const type = ev.event_type ?? ev.type;
        const rec = this.tasks.get(ev.task_id);
        if (rec && ev.to_state && rec.state !== ev.to_state) {
          rec.state = ev.to_state;
          this.#persist();
        }
        yield {
          type, task_id: ev.task_id, seq: ev.seq ?? null,
          from_state: ev.from_state ?? null, to_state: ev.to_state ?? null,
          round: ev.round ?? null, at: ev.created_at ?? ev.at ?? null,
          cursor: ev.cursor ?? cur,
          next_step: nextStepForEvent(type),
        };
        if (task_id && TERMINAL_STATES.includes(ev.to_state)) terminalSeen = true;
      }
      if (terminalSeen) return; // auto-unsubscribe on terminal state
      if (!(page.events?.length)) {
        // Empty long-poll: back off before re-polling. The relay runs on
        // Cloudflare KV free tier (1,000 list/day); continuous 25s polls
        // would burn it. Short timeouts (tests) keep the 50ms anti-hot-loop.
        const wait = poll_timeout_ms >= 5000 ? empty_backoff_ms : 50;
        await new Promise((r) => setTimeout(r, wait));
      }
    }
  }
}

export { isUuid };
