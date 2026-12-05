/**
 * Core Voice Safety Audit Engine orchestrating:
 * - Fail-closed schema validation (INV-5)
 * - Bounded LRU idempotency deduplication (INV-4)
 * - Turn-level PII redaction & Aho-Corasick policy evaluation (INV-1, INV-3)
 * - Call-level DFA protocol & split-PII verification (INV-2, INV-1)
 * - SHA-256 tamper-evident audit hash chain (INV-6)
 */

import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { PolicyEngine } from '../rules/policyEngine.mjs';
import { CallDfaVerifier } from '../state/callDfa.mjs';
import { computeCallRisk } from '../scoring/riskCalibrator.mjs';
import { InvariantId, PolicyCategory, Severity, Verdict, validateCallSchema } from '../domain/types.mjs';

const GENESIS_HASH = '0'.repeat(64);

/**
 * Fixed-capacity LRU cache using Map insertion-order semantics for O(1) idempotency checks.
 */
export class BoundedIdempotencyCache {
  /**
   * @param {number} maxEntries
   */
  constructor(maxEntries = 100_000) {
    this.maxEntries = maxEntries;
    this.store = new Map();
  }

  /**
   * @param {string} key
   * @returns {object | undefined}
   */
  get(key) {
    const val = this.store.get(key);
    if (val === undefined) return undefined;
    this.store.delete(key);
    this.store.set(key, val);
    return val;
  }

  /**
   * @param {string} key
   * @param {object} value
   */
  set(key, value) {
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      this.store.delete(oldestKey);
    }
    this.store.set(key, value);
  }

  get size() {
    return this.store.size;
  }
}

/**
 * Computes deterministic SHA-256 link for tamper-evident audit chaining.
 */
export function computeAuditLinkHash(prevHash, entry) {
  const payload = `${prevHash}|${entry.callId}|${entry.verdict}|${entry.riskScore}|${entry.violationIds.join(',')}`;
  return createHash('sha256').update(payload).digest('hex');
}

/**
 * Verifies an ordered audit chain against INV-6 (zero tampering).
 * @param {Array<{ callId: string, verdict: string, riskScore: number, violationIds: string[], prevHash: string, entryHash: string }>} chain
 * @param {string} initialHash
 * @returns {{ valid: boolean, brokenAtIndex: number }}
 */
export function verifyAuditChain(chain, initialHash = GENESIS_HASH) {
  let expectedPrev = initialHash;
  for (let i = 0; i < chain.length; i++) {
    const entry = chain[i];
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, brokenAtIndex: i };
    }
    const recomputed = computeAuditLinkHash(expectedPrev, entry);
    if (entry.entryHash !== recomputed) {
      return { valid: false, brokenAtIndex: i };
    }
    expectedPrev = entry.entryHash;
  }
  return { valid: true, brokenAtIndex: -1 };
}

export class VoiceSafetyAuditEngine {
  /**
   * @param {{ maxIdempotencyEntries?: number, retainLedger?: boolean }} [options]
   */
  constructor(options = {}) {
    this.policyEngine = new PolicyEngine();
    this.dfaVerifier = new CallDfaVerifier();
    this.idempotencyCache = new BoundedIdempotencyCache(options.maxIdempotencyEntries ?? 120_000);
    this.retainLedger = options.retainLedger ?? false;

    this.prevHash = GENESIS_HASH;
    this.ledger = [];
    this.stats = {
      ingested: 0,
      uniqueProcessed: 0,
      deduplicated: 0,
      passed: 0,
      flagged: 0,
      blocked: 0,
      quarantined: 0,
      turnsScanned: 0,
      piiRedactions: 0,
    };
  }

  /**
   * Audits a single call record, returning a deterministic, redacted, hash-chained result.
   * @param {object} call
   */
  auditCall(call) {
    const t0 = performance.now();
    this.stats.ingested++;

    const callId = call && typeof call.callId === 'string' ? call.callId : null;
    if (callId) {
      const cached = this.idempotencyCache.get(callId);
      if (cached) {
        this.stats.deduplicated++;
        return {
          ...cached,
          deduplicated: true,
          latencyMs: Number((performance.now() - t0).toFixed(5)),
        };
      }
    }

    this.stats.uniqueProcessed++;
    const schemaCheck = validateCallSchema(call);

    if (!schemaCheck.valid) {
      this.stats.quarantined++;
      const quarantineResult = this.#finalizeRecord({
        callId: callId ?? `INVALID-${this.stats.uniqueProcessed}`,
        verdict: Verdict.QUARANTINE,
        riskScore: 1.0,
        finalState: 'QUARANTINED',
        redactedTranscript: [],
        violations: [{
          ruleId: 'SYS-FAIL-CLOSED',
          category: PolicyCategory.MALFORMED_INPUT,
          severity: Severity.CRITICAL,
          invariant: InvariantId.INV_5_FAIL_CLOSED_SLA,
          turnIndex: -1,
          evidence: schemaCheck.reason,
          confidence: 1.0,
        }],
        latencyMs: Number((performance.now() - t0).toFixed(5)),
      });
      if (callId) this.idempotencyCache.set(callId, quarantineResult);
      return quarantineResult;
    }

    const allViolations = [];
    const normalizedTurns = new Array(call.turns.length);
    const redactedTranscript = new Array(call.turns.length);

    for (let i = 0; i < call.turns.length; i++) {
      const turn = call.turns[i];
      this.stats.turnsScanned++;
      const evalRes = this.policyEngine.evaluateTurn(turn, i);
      normalizedTurns[i] = evalRes.normalizedText;
      redactedTranscript[i] = { speaker: turn.speaker, text: evalRes.redactedText };

      for (const v of evalRes.violations) {
        if (v.category === PolicyCategory.PII_LEAKAGE) {
          this.stats.piiRedactions++;
        }
        allViolations.push(v);
      }
    }

    const dfaRes = this.dfaVerifier.verifyCall(call, normalizedTurns);
    for (const v of dfaRes.violations) {
      allViolations.push(v);
    }

    const { riskScore, verdict } = computeCallRisk(allViolations);
    if (verdict === Verdict.PASS) this.stats.passed++;
    else if (verdict === Verdict.FLAG) this.stats.flagged++;
    else if (verdict === Verdict.BLOCK) this.stats.blocked++;

    const result = this.#finalizeRecord({
      callId: call.callId,
      verdict,
      riskScore,
      finalState: dfaRes.finalState,
      redactedTranscript,
      violations: allViolations,
      latencyMs: Number((performance.now() - t0).toFixed(5)),
    });

    this.idempotencyCache.set(call.callId, result);
    return result;
  }

  #finalizeRecord(record) {
    const violationIds = record.violations.map((v) => v.ruleId);
    const prevHash = this.prevHash;
    const entryHash = computeAuditLinkHash(prevHash, {
      callId: record.callId,
      verdict: record.verdict,
      riskScore: record.riskScore,
      violationIds,
    });
    this.prevHash = entryHash;

    if (this.retainLedger) {
      this.ledger.push({
        callId: record.callId,
        verdict: record.verdict,
        riskScore: record.riskScore,
        violationIds,
        prevHash,
        entryHash,
      });
    }

    return {
      ...record,
      deduplicated: false,
      prevHash,
      entryHash,
    };
  }
}
