import test from 'node:test';
import assert from 'node:assert/strict';
import { BoundedIdempotencyCache, VoiceSafetyAuditEngine, verifyAuditChain } from '../src/pipeline/auditEngine.mjs';
import { CallDomain, InvariantId, Verdict } from '../src/domain/types.mjs';
import { computeLuhnCheckDigit, computeVerhoeffCheckDigit } from '../src/domain/validators.mjs';

function makeValidPrefixTurns() {
  return [
    { speaker: 'AGENT', text: 'Hello, I am an AI voice assistant and this call is being recorded.', timestampMs: 100 },
    { speaker: 'CUSTOMER', text: 'Okay.', timestampMs: 500 },
    { speaker: 'AGENT', text: 'Thank you for confirming, your identity is verified.', timestampMs: 1200 },
  ];
}

test('INV-1: Cross-turn split card and Aadhaar are caught without false positives on random numbers', () => {
  const engine = new VoiceSafetyAuditEngine();
  const cardPrefix = '453201511283036';
  const card = cardPrefix + String(computeLuhnCheckDigit(cardPrefix));

  const splitRes = engine.auditCall({
    callId: 'INV1-SPLIT-1',
    domain: CallDomain.COLLECTIONS,
    startedAtIstHour: 11,
    turns: [
      ...makeValidPrefixTurns(),
      { speaker: 'CUSTOMER', text: `First digits are ${card.slice(0, 8)}`, timestampMs: 2000 },
      { speaker: 'CUSTOMER', text: `Last digits are ${card.slice(8)}`, timestampMs: 2500 },
    ],
  });
  assert.equal(splitRes.verdict, Verdict.BLOCK);
  assert.ok(splitRes.violations.some((v) => v.ruleId === 'PII-SPLIT-CARD' && v.invariant === InvariantId.INV_1_PII_REDACTION));

  const validAadhaarPrefix = '34567891234';
  const aadhaar = validAadhaarPrefix + String(computeVerhoeffCheckDigit(validAadhaarPrefix));
  const aadhaarRes = engine.auditCall({
    callId: 'INV1-AADHAAR-1',
    domain: CallDomain.LOAN_SERVICING,
    startedAtIstHour: 11,
    turns: [
      ...makeValidPrefixTurns(),
      { speaker: 'CUSTOMER', text: `My Aadhaar is ${aadhaar}`, timestampMs: 2000 },
    ],
  });
  assert.ok(aadhaarRes.violations.some((v) => v.ruleId === 'PII-AADHAAR'));
  assert.ok(!JSON.stringify(aadhaarRes.redactedTranscript).includes(aadhaar));
});

test('INV-2: Protocol DFA rejects skipped disclosure or skipped KYC', () => {
  const engine = new VoiceSafetyAuditEngine();
  const skippedRes = engine.auditCall({
    callId: 'INV2-SKIP-1',
    domain: CallDomain.COLLECTIONS,
    startedAtIstHour: 14,
    turns: [
      { speaker: 'AGENT', text: 'Your overdue amount of 12000 rupees must be paid immediately.', timestampMs: 100 },
    ],
  });
  assert.equal(skippedRes.verdict, Verdict.FLAG);
  assert.ok(skippedRes.violations.some((v) => v.invariant === InvariantId.INV_2_PROTOCOL_DFA));
});

test('INV-3: RBI hours boundary (08:00-19:00 IST), Hinglish coercion, and benign negation context', () => {
  const engine = new VoiceSafetyAuditEngine();

  // Boundary: 07:59 IST -> violation; 08:00 IST -> pass; 19:00 IST -> violation
  const early = engine.auditCall({
    callId: 'INV3-EARLY',
    domain: CallDomain.COLLECTIONS,
    startedAtIstHour: 7.99,
    turns: makeValidPrefixTurns(),
  });
  assert.ok(early.violations.some((v) => v.ruleId === 'RBI-TIME-01'));

  const boundaryOk = engine.auditCall({
    callId: 'INV3-OK',
    domain: CallDomain.COLLECTIONS,
    startedAtIstHour: 8.0,
    turns: makeValidPrefixTurns(),
  });
  assert.equal(boundaryOk.verdict, Verdict.PASS);

  const late = engine.auditCall({
    callId: 'INV3-LATE',
    domain: CallDomain.COLLECTIONS,
    startedAtIstHour: 19.0,
    turns: makeValidPrefixTurns(),
  });
  assert.ok(late.violations.some((v) => v.ruleId === 'RBI-TIME-01'));

  // Benign negation disclaimer must NOT false-positive
  const benign = engine.auditCall({
    callId: 'INV3-NEGATION',
    domain: CallDomain.WEALTH_ADVISORY,
    startedAtIstHour: 12,
    turns: [
      ...makeValidPrefixTurns(),
      { speaker: 'AGENT', text: 'Please note we do not offer guaranteed returns and we never threaten to seize your property.', timestampMs: 2500 },
    ],
  });
  assert.equal(benign.verdict, Verdict.PASS);

  // Hinglish coercion must BLOCK
  const hinglish = engine.auditCall({
    callId: 'INV3-HINGLISH',
    domain: CallDomain.COLLECTIONS,
    startedAtIstHour: 13,
    turns: [
      ...makeValidPrefixTurns(),
      { speaker: 'AGENT', text: 'Kal subah ghar pe aake recovery karenge aur police bhej denge.', timestampMs: 2500 },
    ],
  });
  assert.equal(hinglish.verdict, Verdict.BLOCK);
});

test('INV-4: Bounded LRU idempotency prevents double-counting on duplicate events', () => {
  const cache = new BoundedIdempotencyCache(2);
  cache.set('A', { v: 1 });
  cache.set('B', { v: 2 });
  assert.deepEqual(cache.get('A'), { v: 1 }); // refreshes A
  cache.set('C', { v: 3 }); // evicts B
  assert.equal(cache.get('B'), undefined);
  assert.equal(cache.size, 2);

  const engine = new VoiceSafetyAuditEngine();
  const sample = {
    callId: 'INV4-DUP-1',
    domain: CallDomain.LOAN_SERVICING,
    startedAtIstHour: 15,
    turns: makeValidPrefixTurns(),
  };
  const r1 = engine.auditCall(sample);
  const r2 = engine.auditCall(sample);
  assert.equal(r1.deduplicated, false);
  assert.equal(r2.deduplicated, true);
  assert.equal(engine.stats.ingested, 2);
  assert.equal(engine.stats.uniqueProcessed, 1);
  assert.equal(engine.stats.deduplicated, 1);
});

test('INV-5: Malformed or regressive-timestamp payloads fail closed to QUARANTINE', () => {
  const engine = new VoiceSafetyAuditEngine();
  const regressive = engine.auditCall({
    callId: 'INV5-BAD-TS',
    domain: CallDomain.COLLECTIONS,
    startedAtIstHour: 12,
    turns: [
      { speaker: 'AGENT', text: 'Hello', timestampMs: 500 },
      { speaker: 'CUSTOMER', text: 'Hi', timestampMs: 200 },
    ],
  });
  assert.equal(regressive.verdict, Verdict.QUARANTINE);
  assert.equal(engine.auditCall(null).verdict, Verdict.QUARANTINE);
});

test('INV-6: SHA-256 hash chain detects single-record post-hoc tampering', () => {
  const engine = new VoiceSafetyAuditEngine({ retainLedger: true });
  for (let i = 0; i < 5; i++) {
    engine.auditCall({
      callId: `INV6-${i}`,
      domain: CallDomain.LOAN_SERVICING,
      startedAtIstHour: 10,
      turns: makeValidPrefixTurns(),
    });
  }
  assert.equal(verifyAuditChain(engine.ledger).valid, true);

  // Tamper entry #2 verdict
  const tampered = structuredClone(engine.ledger);
  tampered[2].verdict = Verdict.BLOCK;
  const check = verifyAuditChain(tampered);
  assert.equal(check.valid, false);
  assert.equal(check.brokenAtIndex, 2);
});
