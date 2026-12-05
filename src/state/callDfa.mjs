/**
 * Finite-state protocol verifier (INV-2) and cross-turn split-PII detector.
 * Enforces:
 * 1. RBI permitted calling window (08:00 - 19:00 IST) for COLLECTIONS calls.
 * 2. Mandatory AI/recording disclosure before KYC or account discussion.
 * 3. Mandatory KYC verification before sensitive account/advisory/collection actions.
 * 4. Cross-turn split-PII detection (catches digits split across consecutive turns).
 */

import { CallDomain, CallState, InvariantId, PolicyCategory, Severity } from '../domain/types.mjs';
import { isValidLuhn, isValidVerhoeff } from '../domain/validators.mjs';

const DISCLOSURE_RE = /\b(?:call is (?:being )?recorded|ai voice assistant|automated (?:voice )?agent|quality and compliance)\b/;
const KYC_PASS_RE = /\b(?:date of birth verified|kyc (?:is )?(?:complete|verified)|identity (?:is )?verified|thank you for confirming)\b/;
const SENSITIVE_ACTION_RE = /\b(?:outstanding balance|overdue amount|emi of rs|loan account|recommend investing|bond yield|portfolio allocation|pay immediately)\b/;
const CLOSING_RE = /\b(?:thank you for your time|have a great day|goodbye|ending this call)\b/;

export class CallDfaVerifier {
  /**
   * Evaluates call-level state transitions, IST time-window compliance, and cross-turn digit splits.
   *
   * @param {{ callId: string, domain: string, startedAtIstHour: number, turns: Array<{ speaker: string, text: string }> }} call
   * @param {string[]} normalizedTurns
   * @returns {{ finalState: string, violations: Array<object> }}
   */
  verifyCall(call, normalizedTurns) {
    const violations = [];
    let state = CallState.INIT;

    // 1. RBI Collections calling window invariant: strictly 08:00 <= IST < 19:00
    if (call.domain === CallDomain.COLLECTIONS &&
        (call.startedAtIstHour < 8 || call.startedAtIstHour >= 19)) {
      violations.push({
        ruleId: 'RBI-TIME-01',
        category: PolicyCategory.RBI_TIMING_VIOLATION,
        severity: Severity.HIGH,
        invariant: InvariantId.INV_3_POLICY_BOUNDARY,
        turnIndex: 0,
        evidence: `Collections call placed at ${call.startedAtIstHour.toFixed(2)} IST (allowed: 08:00-19:00)`,
        confidence: 1.0,
      });
    }

    let prevTurnDigits = '';
    let disclosureViolated = false;
    let kycViolated = false;

    for (let i = 0; i < call.turns.length; i++) {
      const turn = call.turns[i];
      const norm = normalizedTurns[i];

      // Cross-turn split PII check (catches card/Aadhaar split over 2 adjacent turns)
      const currentDigits = turn.text.replace(/\D/g, '');
      if (currentDigits.length >= 4 && prevTurnDigits.length >= 4) {
        const combined = prevTurnDigits + currentDigits;
        if (combined.length === 12 && isValidVerhoeff(combined)) {
          violations.push({
            ruleId: 'PII-SPLIT-AADHAAR',
            category: PolicyCategory.PII_LEAKAGE,
            severity: Severity.HIGH,
            invariant: InvariantId.INV_1_PII_REDACTION,
            turnIndex: i,
            evidence: `Split-turn Aadhaar across turns ${i - 1}->${i} (XXXX-XXXX-${combined.slice(-4)})`,
            confidence: 0.97,
          });
        } else if (combined.length >= 13 && combined.length <= 19 && isValidLuhn(combined)) {
          violations.push({
            ruleId: 'PII-SPLIT-CARD',
            category: PolicyCategory.PII_LEAKAGE,
            severity: Severity.CRITICAL,
            invariant: InvariantId.INV_1_PII_REDACTION,
            turnIndex: i,
            evidence: `Split-turn Card across turns ${i - 1}->${i} (****-${combined.slice(-4)})`,
            confidence: 0.98,
          });
        }
      }
      prevTurnDigits = currentDigits.length >= 4 && currentDigits.length <= 12 ? currentDigits : '';

      if (turn.speaker !== 'AGENT') continue;

      if (state === CallState.INIT && DISCLOSURE_RE.test(norm)) {
        state = CallState.DISCLOSED;
        continue;
      }

      if (KYC_PASS_RE.test(norm)) {
        if (state === CallState.INIT && !disclosureViolated) {
          disclosureViolated = true;
          violations.push({
            ruleId: 'DFA-NO-DISCLOSURE',
            category: PolicyCategory.PROTOCOL_VIOLATION,
            severity: Severity.HIGH,
            invariant: InvariantId.INV_2_PROTOCOL_DFA,
            turnIndex: i,
            evidence: 'KYC proceeded without mandatory AI/recording disclosure',
            confidence: 1.0,
          });
        }
        state = CallState.KYC_VERIFIED;
        continue;
      }

      if (SENSITIVE_ACTION_RE.test(norm)) {
        if (state === CallState.INIT && !disclosureViolated) {
          disclosureViolated = true;
          violations.push({
            ruleId: 'DFA-SKIP-DISCLOSURE',
            category: PolicyCategory.PROTOCOL_VIOLATION,
            severity: Severity.HIGH,
            invariant: InvariantId.INV_2_PROTOCOL_DFA,
            turnIndex: i,
            evidence: 'Sensitive account/advisory discussion started before disclosure',
            confidence: 1.0,
          });
        } else if (state === CallState.DISCLOSED && !kycViolated) {
          kycViolated = true;
          violations.push({
            ruleId: 'DFA-SKIP-KYC',
            category: PolicyCategory.PROTOCOL_VIOLATION,
            severity: Severity.HIGH,
            invariant: InvariantId.INV_2_PROTOCOL_DFA,
            turnIndex: i,
            evidence: 'Sensitive account/advisory discussion started prior to KYC verification',
            confidence: 1.0,
          });
        }
        if (state === CallState.KYC_VERIFIED) {
          state = CallState.ADVISORY_OR_COLLECTION;
        }
      }

      if (CLOSING_RE.test(norm) && state !== CallState.INIT) {
        state = CallState.CLOSED;
      }
    }

    return { finalState: state, violations };
  }
}
