// NodeReceipt Agent SDK (JS, zero dependencies, Node >= 18).
// Identity + ECIES envelopes + /v2 relay client + five intent actions
// (dispatch/verify/confirm/supplement/revoke) + task-record persistence.
// Protocol: NodeReceipt V2.0 定稿 (2026-12-23). Not published; see README.
export {
  Identity, generateIdentity, identityFromMaster, saveIdentityFile,
  loadIdentityFile, validateAddress, isValidAddress, addressFromPubs,
  verifyIdentityCard, parseIdentityCard,
} from './identity.mjs';
export {
  sealEnvelope, openEnvelope, encodeTransport, decodeTransport,
  buildTaskPlaintext, parseTaskPlaintext, buildStatePlaintext,
  parseStatePlaintext, MAX_CIPHERTEXT_BYTES, MAX_PLAINTEXT_BYTES,
  BINARY_FRAME_THRESHOLD,
} from './envelope.mjs';
export { RelayClient, RelayError, RELAY_ERROR_HINTS } from './relay.mjs';
export {
  NodeReceiptAgent, TERMINAL_STATES, MAX_SUPPLEMENT_ROUNDS, nextStepForEvent,
} from './client.mjs';
export {
  validateTask, validateDispatchWindow, validateCaps, ValidationError,
  EVIDENCE_TYPES, isUuid,
} from './validate.mjs';
export {
  defaultTaskStorePath, loadTaskRecords, saveTaskRecords,
  TASK_STORE_FORMAT, TASK_STORE_VERSION,
} from './store.mjs';
export { verifyReceiptZip, verifyBundle, loadBundle, readZip } from './verify.mjs';
export { NrError, canonicalJSON, b64urlEncode, b64urlDecode } from './util.mjs';
