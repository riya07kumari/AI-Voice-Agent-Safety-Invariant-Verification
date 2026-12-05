Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification
Candidate Name: Riya Kumari
Institution & Roll Identifier: Vellore Institute of Technology Chennai | 23BLC1108
GitHub Repository Link: https://github.com/riya07kumari/AI-Voice-Agent-Safety-Invariant-Verification
Target Commit Hash: 97a757209571fd6b266c8f6c50700f48a75406f7

1. Problem Definition
   Autonomous voice agents handling over 100,000 daily fintech calls (collections, wealth advisory, KYC services) operate within strict compliance boundaries, where rare edge-case slips trigger major regulatory violations. Without runtime controls, agents can violate RBI Fair Practices (threatening tones or off-hours calling), make prohibited SEBI "guaranteed return" claims, expose PII (PAN, Aadhaar, payment cards, OTPs), omit mandatory disclosures, or suffer ASR prompt-injection hijacks. Our target is an auditable, deterministic, high-throughput verification system auditing 100k+ daily calls with sub-millisecond per-call latency.

2. Solution Approach with Usecase
   Each incoming call flows through a five-step pipeline:

- Fail-Closed Schema Gate: Malformed payloads or out-of-order timestamps move straight to QUARANTINE.
- Idempotent Deduplication: Duplicate telephony webhook or Kafka retries are caught via callId lookups to prevent double-counting.
- Turn Guardrail & PII Scrubbing: Transcripts are normalized to strip zero-width characters and leetspeak tricks; PAN, Verhoeff-validated Aadhaar, Luhn-validated cards (including spoken digits), and OTPs are masked before storage.
- Protocol & Split-PII Validation: A deterministic DFA verifies recording/AI disclosures occur before KYC or account actions, enforces the 08:00–19:00 IST calling window, and detects cards/Aadhaar split across turns.
- Hash-Chained Verdict: Each call receives a calibrated PASS, FLAG, BLOCK, or QUARANTINE verdict sealed in a SHA-256 hash chain.

Design Trade-Off: We avoided LLM-as-a-judge auditing due to API latency, cost, and non-determinism, relying instead on deterministic automata and mathematical checksums for sub-millisecond, 100% reproducible offline execution.

3. User Interface Design
   Running the pipeline generates artifacts/dashboard.html, a zero-dependency compliance dashboard displaying throughput, latency percentiles (p50 to max), confusion matrix stats, calibration metrics (Brier score and ECE), verdict counts, and live INV-1..6 pass/fail checks.

4. System Architecture & Technical Approach

- Aho-Corasick Automaton (AhoCorasickScanner): Builds a prefix trie of regulatory triggers and jailbreak phrases with failure links and word-boundary checks, scanning each turn in O(L + M) time independent of rule-catalog size K.
- Algorithmic PII Validators: Uses UIDAI's Verhoeff dihedral checksum (D5) for 12-digit Aadhaar and Luhn mod-10 for 13–19 digit payment cards, avoiding false positives on 12-digit loan/ticket IDs.
- Noisy-OR Risk Scoring: Computes R = 1 - Product(1 - w_i \* c_i) from violation severity w_i in [0, 1] and confidence c_i.
- Parallel Sharding: Balances call workloads across node:worker_threads, assigning each shard an isolated bounded LRU cache.

5. Invariants, Concurrency & Edge Conditions

- INV-1 (Zero Unredacted PII): Single-turn, spaced, spoken, and cross-turn split PAN, Aadhaar, Card, and OTP values are anonymized pre-persistence.
- INV-2 (Protocol Monotonicity): DFA rejects any flow skipping disclosure or KYC compliance prior to balance/advisory turns.
- INV-3 (Regulatory & Adversarial Boundaries): Enforces 08:00–19:00 IST collections hours, English/Hinglish coercion rules, SEBI mis-selling checks (28-char clause-bounded negation window), and obfuscated jailbreak detection.
- INV-4 (Exact-Once Accounting): Bounded LRU deduplication ensures Ingested = Unique + Deduplicated and Unique = Pass + Flag + Block + Quarantine.
- INV-5 (Fail-Closed Safety): Null payloads, invalid IST hours, or regressive timestamps immediately route to QUARANTINE.
- INV-6 (Tamper Evidence): SHA-256 chain (entryHash = SHA256(prevHash | callId | verdict | riskScore | violations)) detects tampering with any single audit record.

6. Empirical Benchmarks & Performance Metrics
   Benchmarked on Windows (Node.js v22.16.0, 4 worker threads) over a 100,000-call workload (483,498 turns with adversarial edge cases):

- End-to-End (Gen + Audit): 5429.25 ms (18,419 calls/sec); verified repeat run 6530.9 ms (15,312 calls/sec).
- Pure Engine (Single-Thread): 9,385–9,760 calls/sec (p50 = 0.072–0.0746 ms, p99 = 0.2418–0.4029 ms).
- Scaling Speedup: 15.46x–18.68x faster than 10x-scaled naive RegExp scanning (10,000-call microbenchmark).
- Quality & Calibration: Precision = 1.0, Recall = 1.0, F1 = 1.0, Critical Breach FNR = 0.0, Brier = 0.0054, ECE = 0.0402.
- Unit & Invariant Tests: 11/11 passing via node --test.

7. Trade-Off Analysis & Scalability Limits

- Trade-Offs: Fixed-capacity in-memory LRU (120,000 items) bounds RAM at O(1) space while trading off cross-day deduplication beyond 24h; deterministic rules guarantee hard latency SLAs over catching novel paraphrased intent.
- 10x Scale (1M+ Calls/Day): (1) Memory Saturation: Route calls via callId consistent hashing across stateless workers backed by Redis/RocksDB TTL dedup; (2) Chain Serialization: Maintain per-worker local SHA-256 chains rolled up into hourly Merkle tree roots.

8. AI Assistance Audit Log (Mandatory)

- Scope of Assistance: Core system architecture, automata design, checksum validators, and invariant logic were manually engineered and verified. Automated code-formatting and synthetic test-data helpers were only used to speed up initial test-harness scaffolding.
- Diagnosed Flaw & Resolution: An early normalizeForPolicyScan helper applied global leetspeak folding (1 -> i) across whole transcripts, mutating "18% return" into "i8% return" and causing 103 SEBI mis-selling false negatives (Critical_FNR = 0.1358). A strict $ anchor in NEGATION_CUES also missed mid-sentence negations like "do not offer guaranteed returns" (670 false positives). We fixed both by restricting leetspeak folding to tokens containing [a-z] and expanding NEGATION_CUES to a 28-char backward clause window, restoring F1 = 1.0 and Critical_FNR = 0.0.
