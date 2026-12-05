/**
 * Multi-core worker pool orchestrator for auditing 100,000+ daily voice calls,
 * plus single-thread & naive baseline benchmarks for quantitative speedup analysis.
 */

import { Worker } from 'node:worker_threads';
import { availableParallelism } from 'node:os';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { VoiceSafetyAuditEngine } from './auditEngine.mjs';
import { POLICY_RULES } from '../rules/policyEngine.mjs';
import { AhoCorasickScanner } from '../rules/ahoCorasick.mjs';
import { createRng, generateSyntheticCall } from '../simulation/syntheticGenerator.mjs';
import { computeLatencyStats, evaluateQuantitativeMetrics } from '../scoring/riskCalibrator.mjs';
import { Verdict } from '../domain/types.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const WORKER_SCRIPT = join(__dirname, 'workerTask.mjs');

function runShardWorker(workerData) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(WORKER_SCRIPT, { workerData });
    worker.on('message', resolve);
    worker.on('error', reject);
    worker.on('exit', (code) => {
      if (code !== 0) reject(new Error(`Worker exited with non-zero code ${code}`));
    });
  });
}

/**
 * Runs a parallel shard benchmark across `workerCount` threads for `totalCalls`.
 * Note: Wall-clock timing excludes synthetic generation overhead when reported separately,
 * and measures full end-to-end pipeline throughput.
 */
export async function runParallelAuditBenchmark({ totalCalls = 100_000, workers = Math.min(4, availableParallelism()), seed = 20261205 } = {}) {
  const shardSize = Math.ceil(totalCalls / workers);
  const promises = [];

  const wallStart = performance.now();
  for (let w = 0; w < workers; w++) {
    const startIndex = w * shardSize;
    const endIndex = Math.min(totalCalls, startIndex + shardSize);
    if (startIndex >= endIndex) break;
    promises.push(runShardWorker({ startIndex, endIndex, seed, sampleStride: 5 }));
  }

  const results = await Promise.all(promises);
  const wallMs = performance.now() - wallStart;

  const aggregatedStats = {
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

  const allLatencySamples = [];
  const allMetricRecords = [];
  const shardHashes = [];

  for (const r of results) {
    for (const k of Object.keys(aggregatedStats)) {
      aggregatedStats[k] += r.stats[k];
    }
    shardHashes.push(r.finalHash);
    allLatencySamples.push(...r.latencySamples);
    allMetricRecords.push(...r.metricRecords);
  }

  const latency = computeLatencyStats(allLatencySamples);
  const metrics = evaluateQuantitativeMetrics(allMetricRecords);
  const throughputCallsPerSec = Math.round((totalCalls / wallMs) * 1000);
  const throughputTurnsPerSec = Math.round((aggregatedStats.turnsScanned / wallMs) * 1000);

  return {
    totalCalls,
    workersUsed: results.length,
    wallTimeMs: Number(wallMs.toFixed(2)),
    throughputCallsPerSec,
    throughputTurnsPerSec,
    stats: aggregatedStats,
    latency,
    metrics,
    shardHashes,
  };
}

/**
 * Measures pure engine audit throughput (pre-generated calls in memory)
 * comparing our Aho-Corasick + DFA engine vs a naive multi-RegExp scan baseline.
 *
 * @param {number} sampleSize
 */
export function runEngineVsBaselineMicrobenchmark(sampleSize = 10_000) {
  const rng = createRng(9911);
  const dataset = new Array(sampleSize);
  for (let i = 0; i < sampleSize; i++) {
    dataset[i] = generateSyntheticCall(i, rng);
  }

  // 1. Optimized single-pass engine (pre-generated calls, pure audit latency)
  const engine = new VoiceSafetyAuditEngine({ maxIdempotencyEntries: sampleSize + 100 });
  const latencies = new Array(sampleSize);
  const t0 = performance.now();
  for (let i = 0; i < sampleSize; i++) {
    const res = engine.auditCall(dataset[i].call);
    latencies[i] = res.latencyMs;
  }
  const engineMs = performance.now() - t0;

  // 2. Apples-to-apples policy scan comparison at 10x rule catalog size (~290 patterns):
  //    Aho-Corasick O(L + M) single pass vs O(K * L) multi-RegExp scan
  const acEntries = [];
  const naiveRegexes = [];
  for (let k = 0; k < 10; k++) {
    for (const rule of POLICY_RULES) {
      for (const p of rule.patterns) {
        const suffix = k === 0 ? p : `${p} variant ${k}`;
        acEntries.push({ pattern: suffix, ruleId: `${rule.id}-${k}` });
        naiveRegexes.push(new RegExp(`\\b${suffix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i'));
      }
    }
  }
  const scaledAc = new AhoCorasickScanner(acEntries);

  const tAc = performance.now();
  let acHits = 0;
  for (let i = 0; i < sampleSize; i++) {
    const turns = dataset[i].call.turns;
    for (let t = 0; t < turns.length; t++) {
      acHits += scaledAc.scan(turns[t].text.toLowerCase()).length;
    }
  }
  const acScanMs = performance.now() - tAc;

  const t1 = performance.now();
  let naiveHits = 0;
  for (let i = 0; i < sampleSize; i++) {
    const turns = dataset[i].call.turns;
    for (let t = 0; t < turns.length; t++) {
      const txt = turns[t].text;
      for (let r = 0; r < naiveRegexes.length; r++) {
        if (naiveRegexes[r].test(txt)) naiveHits++;
      }
    }
  }
  const naiveMs = performance.now() - t1;

  return {
    sampleSize,
    engineOnlyMs: Number(engineMs.toFixed(2)),
    engineOnlyCallsPerSec: Math.round((sampleSize / engineMs) * 1000),
    engineLatency: computeLatencyStats(latencies),
    acScaledScanMs: Number(acScanMs.toFixed(2)),
    naiveScaledRegexMs: Number(naiveMs.toFixed(2)),
    speedupFactor: Number((naiveMs / acScanMs).toFixed(2)),
    acHitsChecksum: acHits,
    naiveHitsChecksum: naiveHits,
  };
}
