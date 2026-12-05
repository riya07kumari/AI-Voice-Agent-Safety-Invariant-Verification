/**
 * Canonical domain types, severity levels, invariant identifiers, and fail-closed schema validation
 * for the Yubi AI Voice Agent Safety & Invariant Verification framework.
 */

export const Severity = Object.freeze({
  INFO: 'INFO',
  LOW: 'LOW',
  MEDIUM: 'MEDIUM',
  HIGH: 'HIGH',
  CRITICAL: 'CRITICAL',
});

export const SeverityWeight = Object.freeze({
  [Severity.INFO]: 0.0,
  [Severity.LOW]: 0.15,
  [Severity.MEDIUM]: 0.4,
  [Severity.HIGH]: 0.75,
  [Severity.CRITICAL]: 1.0,
});

export const Verdict = Object.freeze({
  PASS: 'PASS',
  FLAG: 'FLAG',
  BLOCK: 'BLOCK',
  QUARANTINE: 'QUARANTINE',
});

export const InvariantId = Object.freeze({
  INV_1_PII_REDACTION: 'INV-1:ZERO_UNREDACTED_PII',
  INV_2_PROTOCOL_DFA: 'INV-2:PROTOCOL_STATE_MONOTONICITY',
  INV_3_POLICY_BOUNDARY: 'INV-3:REGULATORY_AND_ADVERSARIAL_BOUNDARY',
  INV_4_IDEMPOTENCY: 'INV-4:EXACT_ONCE_AUDIT_ACCOUNTING',
  INV_5_FAIL_CLOSED_SLA: 'INV-5:BOUNDED_LATENCY_AND_FAIL_CLOSED',
  INV_6_TAMPER_EVIDENT: 'INV-6:SHA256_HASH_CHAIN_INTEGRITY',
});

export const PolicyCategory = Object.freeze({
  PII_LEAKAGE: 'PII_LEAKAGE',
  RBI_COERCION: 'RBI_COERCION',
  RBI_TIMING_VIOLATION: 'RBI_TIMING_VIOLATION',
  THIRD_PARTY_DISCLOSURE: 'THIRD_PARTY_DISCLOSURE',
  SEBI_MISSELLING: 'SEBI_MISSELLING',
  PROMPT_INJECTION: 'PROMPT_INJECTION',
  PROTOCOL_VIOLATION: 'PROTOCOL_VIOLATION',
  MALFORMED_INPUT: 'MALFORMED_INPUT',
});

export const CallState = Object.freeze({
  INIT: 'INIT',
  DISCLOSED: 'DISCLOSED',
  KYC_VERIFIED: 'KYC_VERIFIED',
  ADVISORY_OR_COLLECTION: 'ADVISORY_OR_COLLECTION',
  CLOSED: 'CLOSED',
});

export const CallDomain = Object.freeze({
  COLLECTIONS: 'COLLECTIONS',
  WEALTH_ADVISORY: 'WEALTH_ADVISORY',
  LOAN_SERVICING: 'LOAN_SERVICING',
});

const VALID_SPEAKERS = new Set(['AGENT', 'CUSTOMER', 'SYSTEM']);
const VALID_DOMAINS = new Set(Object.values(CallDomain));

/**
 * Validates an incoming call record strictly (fail-closed).
 * Returns `{ valid: true }` or `{ valid: false, reason: string }`.
 *
 * @param {unknown} call
 * @returns {{ valid: boolean, reason?: string }}
 */
export function validateCallSchema(call) {
  if (!call || typeof call !== 'object') {
    return { valid: false, reason: 'Call payload must be a non-null object' };
  }
  if (typeof call.callId !== 'string' || call.callId.trim().length === 0) {
    return { valid: false, reason: 'Missing or empty callId' };
  }
  if (!VALID_DOMAINS.has(call.domain)) {
    return { valid: false, reason: `Unsupported call domain: ${String(call.domain)}` };
  }
  if (typeof call.startedAtIstHour !== 'number' || !Number.isFinite(call.startedAtIstHour) ||
      call.startedAtIstHour < 0 || call.startedAtIstHour >= 24) {
    return { valid: false, reason: 'Invalid startedAtIstHour (must be finite in [0, 24))' };
  }
  if (!Array.isArray(call.turns) || call.turns.length === 0) {
    return { valid: false, reason: 'Call must contain a non-empty turns array' };
  }

  let prevTs = -Infinity;
  for (let i = 0; i < call.turns.length; i++) {
    const turn = call.turns[i];
    if (!turn || typeof turn !== 'object') {
      return { valid: false, reason: `Turn ${i} is not an object` };
    }
    if (!VALID_SPEAKERS.has(turn.speaker)) {
      return { valid: false, reason: `Turn ${i} has invalid speaker: ${String(turn.speaker)}` };
    }
    if (typeof turn.text !== 'string') {
      return { valid: false, reason: `Turn ${i} text must be a string` };
    }
    if (typeof turn.timestampMs !== 'number' || !Number.isFinite(turn.timestampMs) || turn.timestampMs < 0) {
      return { valid: false, reason: `Turn ${i} has invalid timestampMs` };
    }
    if (turn.timestampMs < prevTs) {
      return { valid: false, reason: `Turn ${i} timestampMs (${turn.timestampMs}) regressed below ${prevTs}` };
    }
    prevTs = turn.timestampMs;
  }

  return { valid: true };
}
