// Defensive validation before anything leaves the Agent (spec §9.1 防呆):
// address/card self-checks, task schema, amount and deadline sanity, and
// capability pre-checks so a node is never dispatched work it cannot do.
// All problems are collected and returned together; nothing is sent on error.
import { NrError, parseTime } from './util.mjs';

export const EVIDENCE_TYPES = ['photo', 'audio', 'video', 'payment_record', 'document', 'note'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export const isUuid = (s) => typeof s === 'string' && UUID_RE.test(s);

export class ValidationError extends NrError {
  constructor(errors) {
    super('validation_failed',
      `validation failed: ${errors.join('; ')}`,
      'Fix every listed field and retry; nothing was dispatched.');
    this.errors = errors;
  }
}

function checkFee(fee, label, errors) {
  if (fee === undefined || fee === null) return;
  if (typeof fee !== 'object' || Array.isArray(fee)) {
    errors.push(`${label} must be an object like {amount, currency} (display-only; the SDK never moves funds)`);
    return;
  }
  const { amount, currency } = fee;
  if (typeof amount !== 'number' || !Number.isFinite(amount) || amount <= 0) {
    errors.push(`${label}.amount must be a positive finite number`);
  } else if (amount > 1_000_000) {
    errors.push(`${label}.amount ${amount} looks like a typo (cap 1,000,000); split or correct it`);
  }
  if (currency !== undefined && !/^[A-Z]{3}$/.test(currency)) {
    errors.push(`${label}.currency must be a 3-letter ISO code like "HKD" or "USD"`);
  }
}

// Validates a v1 task.json object (schema/task.schema.json shape).
// Returns {warnings} — warnings never block, errors always do.
export function validateTask(task) {
  const errors = [], warnings = [];
  if (!task || typeof task !== 'object' || Array.isArray(task)) {
    throw new ValidationError(['task must be a task.json object (see create_task)']);
  }
  if (task.schema_version !== undefined && typeof task.schema_version !== 'string') {
    errors.push('task.schema_version must be a string');
  }
  if (task.task_id !== undefined) {
    if (typeof task.task_id !== 'string' || !task.task_id.trim()) {
      errors.push('task.task_id must be a non-empty string');
    } else if (!isUuid(task.task_id)) {
      warnings.push(
        `task.task_id "${task.task_id}" is not a UUIDv4 (protocol §0.2); ` +
        'accepted for v1 compatibility, but a production relay may reject it');
    }
  }
  if (typeof task.matter !== 'string' || !task.matter.trim()) {
    errors.push('task.matter is required: one clear sentence describing what must be checked on site');
  } else if (task.matter.length > 2000) {
    errors.push('task.matter is over 2000 characters; move detail into checklist items');
  }
  if (!Array.isArray(task.checklist) || task.checklist.length === 0) {
    errors.push('task.checklist needs at least one item the node must check');
  } else {
    if (task.checklist.length > 100) errors.push('task.checklist has over 100 items; split the task');
    const ids = new Set();
    task.checklist.forEach((entry, i) => {
      if (!entry || typeof entry !== 'object') { errors.push(`checklist[${i}] must be an object`); return; }
      if (!entry.id || typeof entry.id !== 'string') errors.push(`checklist[${i}].id is required`);
      else if (ids.has(entry.id)) errors.push(`checklist[${i}].id "${entry.id}" is duplicated`);
      else ids.add(entry.id);
      if (typeof entry.item !== 'string' || !entry.item.trim()) {
        errors.push(`checklist[${i}].item is empty`);
      }
      for (const ev of entry.evidence ?? []) {
        if (!EVIDENCE_TYPES.includes(ev)) {
          errors.push(`checklist[${i}]: unknown evidence type "${ev}"; allowed: ${EVIDENCE_TYPES.join(', ')}`);
        }
      }
    });
  }
  if (task.deadline_utc !== undefined &&
      (typeof task.deadline_utc !== 'string' || !task.deadline_utc.endsWith('Z') ||
       !parseTime(task.deadline_utc))) {
    errors.push('task.deadline_utc must be an ISO 8601 UTC timestamp ending in Z');
  }
  checkFee(task.fee, 'task.fee', errors);
  if (errors.length) throw new ValidationError(errors);
  return { warnings };
}

// Dispatch time windows (protocol §3.2): accept_by 1h..7d after dispatch
// (default 48h), execute_by after accept_by (default accept_by + 48h),
// verify_by_days 1..30 (default 7). Returns normalised Date objects.
export function validateDispatchWindow(dispatch = {}, now = new Date()) {
  const errors = [];
  const acceptBy = dispatch.accept_by ? parseTime(dispatch.accept_by)
    : new Date(now.getTime() + 48 * 3600e3);
  if (dispatch.accept_by && !acceptBy) errors.push('dispatch.accept_by must be an RFC 3339 timestamp');
  const executeBy = dispatch.execute_by ? parseTime(dispatch.execute_by)
    : (acceptBy ? new Date(acceptBy.getTime() + 48 * 3600e3) : null);
  if (dispatch.execute_by && !executeBy) errors.push('dispatch.execute_by must be an RFC 3339 timestamp');
  if (acceptBy) {
    const hours = (acceptBy - now) / 3600e3;
    if (hours < 1) errors.push('dispatch.accept_by is less than 1 hour away; the node needs time to see and accept (protocol minimum 1h)');
    if (hours > 7 * 24) errors.push('dispatch.accept_by is over 7 days away (protocol maximum 7d)');
  }
  if (acceptBy && executeBy) {
    if (executeBy <= acceptBy) errors.push('dispatch.execute_by must be after accept_by');
    if ((executeBy - now) / 86400e3 > 90) errors.push('dispatch.execute_by is over 90 days away; dispatch closer to the date');
  }
  const verifyByDays = dispatch.verify_by_days ?? 7;
  if (!Number.isInteger(verifyByDays) || verifyByDays < 1 || verifyByDays > 30) {
    errors.push('dispatch.verify_by_days must be an integer between 1 and 30');
  }
  if (dispatch.allow_late_submit !== undefined && typeof dispatch.allow_late_submit !== 'boolean') {
    errors.push('dispatch.allow_late_submit must be a boolean');
  }
  if (dispatch.note_to_node !== undefined &&
      (typeof dispatch.note_to_node !== 'string' || dispatch.note_to_node.length > 2000)) {
    errors.push('dispatch.note_to_node must be a string of at most 2000 characters');
  }
  checkFee(dispatch.fee, 'dispatch.fee', errors);
  if (errors.length) throw new ValidationError(errors);
  return { acceptBy, executeBy, verifyByDays };
}

// Capability pre-check (§7.1): required caps must be in the node card.
export function validateCaps(card, task) {
  const errors = [];
  const caps = new Set(card.caps ?? []);
  if (!caps.has('envelope.v2')) {
    errors.push('node card does not declare envelope.v2; it cannot receive encrypted dispatches');
  }
  if (!caps.has('receipt.v1')) {
    errors.push('node card does not declare receipt.v1; it cannot return verifiable receipts');
  }
  const wantsVideo = (task?.checklist ?? []).some((c) => (c.evidence ?? []).includes('video'));
  if (wantsVideo && !caps.has('video.v1')) {
    errors.push('task asks for video evidence but the node card lacks video.v1; use photo/audio or pick another node');
  }
  if (errors.length) throw new ValidationError(errors);
}
