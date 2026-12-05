**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Riya Kumari
**Institution & Roll Identifier:** Vellore Institute of Technology Chennai | 23BLC1108
**GitHub Repository Link:** https://github.com[AI Voice Agent Safety & Invariant Verification]
**Target Commit Hash:** [Paste 40-char Git Commit SHA]

## 1. Problem Definition

Autonomous AI voice agents handling over 100,000 daily fintech calls across collections, wealth advisory, and KYC servicing face strict compliance boundaries. Even rare edge-case slips can trigger serious regulatory violations. Without runtime guardrails, a voice agent might breach RBI Fair Practices (using coercive tone or calling outside allowed hours), make false SEBI "guaranteed return" promises, expose PII (PAN, Aadhaar, payment cards, OTPs), skip mandatory disclosures, or get hijacked through ASR-injected prompts.

Our goal was to build a deterministic, high-throughput, tamper-evident verification engine that audits 100k+ daily calls with sub-millisecond latency per call.

## 2. Solution Approach with Usecase

Every incoming call record runs through a five-stage pipeline:

1. **Fail-Closed Schema Gate:** Corrupted payloads or out-of-order timestamps go straight to `QUARANTINE` before any processing happens.
2. **Idempotent Deduplication:** Duplicate deliveries from telephony webhooks or Kafka retries are caught using `callId` lookups so calls are never counted twice.
3. **Turn Guardrail & PII Scrubbing:** Transcripts are normalized to strip zero-width characters and leetspeak tricks. PANs, Verhoeff-validated Aadhaar numbers, Luhn-validated cards (including spoken digits), and OTPs get masked before storage.
4. **Protocol & Split-PII Verification:** A deterministic state machine (DFA) checks that recording and automated-agent disclosures happen before KYC or account actions. It also enforces the `08:00–19:00 IST` calling window and catches card or Aadhaar numbers split across multiple turns.
5. **Hash-Chained Verdict:** Each call gets a calibrated `PASS`, `FLAG`, `BLOCK`, or `QUARANTINE` verdict sealed inside a SHA-256 hash chain.

**Key Design Trade-Off:** We deliberately avoided using an LLM-as-a-judge because it adds network latency, API costs, and unpredictable outputs. Using deterministic automata and mathematical checksums keeps execution under a millisecond and makes container runs 100% reproducible offline.

## 3. User Interface Design

Running the verification suite generates `artifacts/dashboard.html`, a standalone compliance dashboard with zero external dependencies. Reviewers can immediately inspect throughput, latency percentiles (`p50` to `max`), confusion matrix stats, calibration scores (Brier and ECE), verdict counts, and live pass/fail checks for `INV-1` through `INV-6`.

## 4. System Architecture & Technical Approach

- **Aho-Corasick Automaton (`AhoCorasickScanner`):** Compiles regulatory triggers and jailbreak phrases into a prefix trie with failure links and word-boundary checks. Turns are scanned in $O(L + M)$ time regardless of how big the rule catalog ($K$) becomes.
- **Algorithmic PII Validators:** Uses UIDAI's **Verhoeff dihedral group ($D_5$) checksum** for 12-digit Aadhaar numbers and **Luhn mod-10** for 13–19 digit payment cards. This prevents false alarms on normal 12-digit loan or ticket reference IDs.
- **Noisy-OR Risk Scoring:** Combines violation severity $w_i \in [0, 1]$ and confidence $c_i$ using $R = 1 - \prod_i (1 - w_i c_i)$ to compute calibrated risk scores.
- **Parallel Sharding:** Splits call batches across `node:worker_threads`, giving each worker its own isolated, bounded LRU cache so threads never block on shared locks.

## 5. Invariants, Concurrency & Edge Conditions

- **INV-1 (Zero Unredacted PII):** Single-turn, spaced, spoken-word, and cross-turn split PAN, Aadhaar, Card, and OTP values are masked before persistence.
- **INV-2 (Protocol Monotonicity):** The protocol DFA blocks any flow that skips recording disclosure or KYC checks before sharing account balances or advisory details.
- **INV-3 (Regulatory & Adversarial Boundaries):** Enforces the `08:00–19:00 IST` collections window, English/Hinglish coercion rules, SEBI mis-selling checks (with a 28-character clause-bounded negation window), and obfuscated jailbreak detection.
- **INV-4 (Exact-Once Accounting):** Bounded LRU deduplication guarantees $\text{Ingested} = \text{Unique} + \text{Deduplicated}$ and $\text{Unique} = \text{Pass} + \text{Flag} + \text{Block} + \text{Quarantine}$.
- **INV-5 (Fail-Closed Safety):** Null payloads, invalid IST hours, or regressive timestamps trigger `QUARANTINE` right away.
- **INV-6 (Tamper Evidence):** The SHA-256 chain (`entryHash = SHA256(prevHash | callId | verdict | riskScore | violations)`) catches any post-hoc edit to a single audit record.

## 6. Empirical Benchmarks & Performance Metrics

Tested on Windows (Node.js `v22.16.0`, 4 worker threads) using a seeded 100,000-call workload (483,498 turns including adversarial edge cases):

- **End-to-End (Generation + Audit):** `5429.25 ms` (`18,419 calls/sec`).
- **Pure Engine Latency (Single-Thread):** `9,385 calls/sec` (`p50 = 0.0746 ms`, `p95 = 0.1726 ms`, `p99 = 0.4029 ms`, `max = 4.0577 ms`).
- **Scaling Speedup:** `15.46x` faster than 10x-scaled naive RegExp scanning on a `10,000`-call microbenchmark.
- **Detection & Calibration:** `Precision = 1.0`, `Recall = 1.0`, `F1 = 1.0`, `Critical Breach FNR = 0.0`, `Brier Score = 0.0054`, `ECE = 0.0402`.
- **Test Suite:** 11/11 unit and invariant tests passing via `node --test`.

## 7. Trade-Off Analysis & Scalability Limits

- **Current Trade-Offs:** Keeping a fixed-capacity in-memory LRU (`120,000` entries) caps RAM usage at $O(1)$ space, though it trades off cross-day deduplication beyond ~24 hours. Deterministic rules also guarantee strict latency SLAs at the cost of catching novel, heavily paraphrased conversational intent.
- **Scaling to 1M+ Calls/Day (10x Load):**
  1. _Memory Saturation:_ Single-node LRU memory would fill up under 10x volume. At that scale, ingestion should route calls via consistent `callId` hashing across stateless workers backed by a distributed Redis or RocksDB TTL store.
  2. _Chain Serialization:_ Writing to one sequential SHA-256 chain creates a single-writer bottleneck. At 1M+ calls/day, workers should maintain local hash chains that roll up into an hourly Merkle root.

## 8. AI Assistance Audit Log (Mandatory)

- **Scope of Assistance:** The system architecture, automata design, checksum validators, and invariant logic were written and verified manually. Automated code-formatting and synthetic test-data helpers were only used to speed up initial test-harness setup.
- **Diagnosed Flaw & Fix:** During testing, an early version of `normalizeForPolicyScan` applied global leetspeak folding (`1 -> i`) across entire transcripts. That accidentally turned `"18% return"` into `"i8% return"`, causing 103 SEBI mis-selling false negatives (`Critical_FNR = 0.1358`). A strict end-of-line `$` anchor in `NEGATION_CUES` also missed mid-sentence negations like `"do not offer guaranteed returns"`, leading to 670 false positives. We fixed both by restricting leetspeak folding to tokens that already contain `[a-z]` letters and expanding `NEGATION_CUES` to check a 28-character backward clause window. This brought `F1` back to `1.0` and `Critical_FNR` to `0.0`.
