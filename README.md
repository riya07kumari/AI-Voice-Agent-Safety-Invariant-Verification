# Yubi Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

A deterministic, zero-dependency, multi-core validation framework that continuously audits autonomous fintech voice agents at **100,000+ daily call scale** against regulatory boundaries (RBI Fair Practices, SEBI mis-selling), unredacted PII leakage, protocol state-machine violations, and adversarial ASR prompt injections.

## One-Command Execution Routine

Run the complete test suite, 100,000-call parallel audit benchmark, and invariant verification gate in one command (~9 seconds, well under the 3-minute budget):

```bash
npm test && npm start
```

Or via `make` / Docker:

```bash
make run
# OR
docker build -t yubi-voice-safety . && docker run --rm yubi-voice-safety
```

Generated reports are saved to:
- `artifacts/audit_report.json` — quantitative confusion matrix, calibration (Brier/ECE), latency percentiles, and invariant check statuses
- `artifacts/dashboard.html` — static compliance & observability dashboard

## Architectural Execution Flow

1. **Fail-Closed Schema Gate (`src/domain/types.mjs`)**: Rejects malformed payloads, invalid IST hours, or non-monotonic turn timestamps directly to `QUARANTINE` (`INV-5`).
2. **Bounded Idempotency Deduplication (`src/pipeline/auditEngine.mjs`)**: O(1) bounded LRU cache keyed by `callId` prevents double-alerting on at-least-once event redeliveries (`INV-4`).
3. **Adversarial Normalization & Algorithmic PII Redaction (`src/domain/validators.mjs`)**: Strips zero-width characters, folds alphanumeric leetspeak while preserving pure numeric values, and validates Aadhaar (**Verhoeff dihedral checksum**), Payment Cards (**Luhn mod-10**), PAN schema, spoken-digit obfuscations, and OTP/CVV leaks (`INV-1`).
4. **Single-Pass Multi-Pattern Policy Engine (`src/rules/ahoCorasick.mjs`, `src/rules/policyEngine.mjs`)**: Compiles RBI, SEBI, and jailbreak triggers into an $O(L + M)$ Aho-Corasick automaton with negation-window disambiguation (`INV-3`).
5. **Protocol DFA & Cross-Turn Split-PII Verifier (`src/state/callDfa.mjs`)**: Enforces mandatory AI/recording disclosure -> KYC -> sensitive action monotonicity, RBI calling hours (`08:00–19:00 IST`), and detects split-turn card/Aadhaar numbers (`INV-2`).
6. **Tamper-Evident Audit Chain (`src/pipeline/auditEngine.mjs`)**: Links every verdict via SHA-256 hash chaining (`INV-6`).

## Repository Layout

```text
yubi-challenge-4/
├── README.md
├── SUBMISSION.md
├── Dockerfile
├── Makefile
├── package.json
├── src/
│   ├── main.mjs
│   ├── domain/
│   │   ├── types.mjs
│   │   └── validators.mjs
│   ├── rules/
│   │   ├── ahoCorasick.mjs
│   │   └── policyEngine.mjs
│   ├── state/
│   │   └── callDfa.mjs
│   ├── scoring/
│   │   └── riskCalibrator.mjs
│   ├── pipeline/
│   │   ├── auditEngine.mjs
│   │   ├── workerPool.mjs
│   │   └── workerTask.mjs
│   └── simulation/
│       └── syntheticGenerator.mjs
└── tests/
    ├── validators.test.mjs
    └── invariants.test.mjs
```
