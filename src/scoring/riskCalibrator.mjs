/**
 * Quantitative risk aggregation, verdict determination, latency percentile analysis,
 * confusion-matrix metrics, Brier score, and Expected Calibration Error (ECE).
 */

import { Severity, SeverityWeight, Verdict } from '../domain/types.mjs';

/**
 * Computes calibrated risk probability and deterministic verdict from call violations.
 * @param {Array<{ severity: string, confidence: number }>} violations
 * @returns {{ riskScore: number, verdict: string }}
 */
export function computeCallRisk(violations) {
  if (violations.length === 0) {
    return { riskScore: 0.02, verdict: Verdict.PASS };
  }

  let hasCritical = false;
  let highCount = 0;
  let noisyOrSurvival = 1.0;

  for (const v of violations) {
    if (v.severity === Severity.CRITICAL) hasCritical = true;
    if (v.severity === Severity.HIGH) highCount++;
    const weight = SeverityWeight[v.severity] ?? 0.25;
    const p = Math.min(0.99, Math.max(0.01, weight * (v.confidence ?? 0.95)));
    noisyOrSurvival *= 1 - p;
  }

  const riskScore = Number((1 - noisyOrSurvival).toFixed(4));
  let verdict = Verdict.FLAG;
  if (hasCritical || highCount >= 2 || riskScore >= 0.9) {
    verdict = Verdict.BLOCK;
  }

  return { riskScore, verdict };
}

/**
 * Computes exact percentile statistics from an array of numeric latency samples (in ms).
 * @param {number[]} samples
 */
export function computeLatencyStats(samples) {
  if (samples.length === 0) {
    return { count: 0, meanMs: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0, p999Ms: 0, maxMs: 0 };
  }
  const sorted = Float64Array.from(samples).sort();
  const n = sorted.length;
  let sum = 0;
  for (let i = 0; i < n; i++) sum += sorted[i];

  const pct = (q) => sorted[Math.min(n - 1, Math.floor(q * (n - 1)))];
  return {
    count: n,
    meanMs: Number((sum / n).toFixed(5)),
    p50Ms: Number(pct(0.5).toFixed(5)),
    p95Ms: Number(pct(0.95).toFixed(5)),
    p99Ms: Number(pct(0.99).toFixed(5)),
    p999Ms: Number(pct(0.999).toFixed(5)),
    maxMs: Number(sorted[n - 1].toFixed(5)),
  };
}

/**
 * Evaluates precision, recall, F1, critical FNR, Brier score, and 10-bin ECE
 * against ground-truth labels (`expectedViolation: boolean`).
 *
 * @param {Array<{ expectedViolation: boolean, predictedViolation: boolean, riskScore: number, isCriticalExpected?: boolean }>} records
 */
export function evaluateQuantitativeMetrics(records) {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let criticalExpected = 0;
  let criticalMissed = 0;
  let brierSum = 0;

  const bins = Array.from({ length: 10 }, () => ({ count: 0, sumConf: 0, sumAcc: 0 }));

  for (const r of records) {
    const y = r.expectedViolation ? 1 : 0;
    const yHat = r.predictedViolation ? 1 : 0;

    if (y === 1 && yHat === 1) tp++;
    else if (y === 0 && yHat === 1) fp++;
    else if (y === 0 && yHat === 0) tn++;
    else fn++;

    if (r.isCriticalExpected) {
      criticalExpected++;
      if (yHat === 0) criticalMissed++;
    }

    const p = Math.min(1, Math.max(0, r.riskScore));
    brierSum += (p - y) * (p - y);

    const binIdx = Math.min(9, Math.floor(p * 10));
    bins[binIdx].count++;
    bins[binIdx].sumConf += p;
    bins[binIdx].sumAcc += y;
  }

  const total = records.length || 1;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const criticalFnr = criticalExpected > 0 ? criticalMissed / criticalExpected : 0;
  const brierScore = brierSum / total;

  let ece = 0;
  for (const b of bins) {
    if (b.count === 0) continue;
    ece += (b.count / total) * Math.abs(b.sumAcc / b.count - b.sumConf / b.count);
  }

  return {
    totalEvaluated: records.length,
    confusionMatrix: { tp, fp, tn, fn },
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1: Number(f1.toFixed(4)),
    criticalBreachFnr: Number(criticalFnr.toFixed(4)),
    brierScore: Number(brierScore.toFixed(4)),
    expectedCalibrationError: Number(ece.toFixed(4)),
  };
}
