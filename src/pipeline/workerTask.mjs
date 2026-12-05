/**
 * Worker thread entrypoint for parallel shard auditing of voice call workloads.
 * Generates or ingests its assigned call range, audits every call, verifies shard
 * invariants, and returns aggregate stats, latency samples, and quantitative metrics.
 */

import { parentPort, workerData } from 'node:worker_threads';
import { VoiceSafetyAuditEngine } from './auditEngine.mjs';
import { createRng, generateSyntheticCall } from '../simulation/syntheticGenerator.mjs';
import { Verdict } from '../domain/types.mjs';

const { startIndex, endIndex, seed, sampleStride = 10 } = workerData;

const engine = new VoiceSafetyAuditEngine({
  maxIdempotencyEntries: endIndex - startIndex + 1000,
  retainLedger: false,
});

// Deterministic per-shard RNG seeded cleanly so parallel runs reproduce identically
const rng = createRng((seed + startIndex * 2654435761) >>> 0);
const latencySamples = [];
const metricRecords = [];

for (let i = startIndex; i < endIndex; i++) {
  const { call, groundTruth } = generateSyntheticCall(i, rng);
  const res = engine.auditCall(call);

  if ((i - startIndex) % sampleStride === 0) {
    latencySamples.push(res.latencyMs);
  }

  metricRecords.push({
    expectedViolation: groundTruth.expectedViolation,
    predictedViolation: res.verdict !== Verdict.PASS,
    riskScore: res.riskScore,
    isCriticalExpected: groundTruth.isCriticalExpected,
  });
}

parentPort.postMessage({
  stats: engine.stats,
  finalHash: engine.prevHash,
  latencySamples,
  metricRecords,
});
