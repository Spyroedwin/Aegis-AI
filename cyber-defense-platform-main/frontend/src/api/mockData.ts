// src/api/mockData.ts
// Used only when VITE_USE_MOCK_AUTH=true — gives components fake data to render

import type { Alert } from "../types/alert";
import type { ModelStats } from "../types/model";

export const MOCK_MODEL_STATS: ModelStats = {
  accuracy: 0.921,
  false_positive_rate: 0.034,
  false_negative_rate: 0.018,
  model_version: "xgb-v2.4.1",
  last_retrain: "2025-04-10T03:15:00Z",
  training_active: false,
  alerts_today: 247,
  incidents_open: 12,
};

const TYPES = [
  "dos",
  "brute_force",
  "port_scan",
  "c2",
  "malware",
  "insider",
  "honeypot",
  "anomaly",
] as const;
const SEVS = ["critical", "high", "medium", "low"] as const;
const MITRE = [
  "TA0001",
  "TA0002",
  "TA0003",
  "TA0006",
  "TA0007",
  "TA0008",
  "TA0011",
  "TA0040",
];
const IPS = ["192.168.1.", "10.0.0.", "172.16.0.", "203.0.113."];

function randInt(min: number, max: number) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function randIP() {
  return IPS[randInt(0, IPS.length - 1)] + randInt(1, 254);
}

function randItem<T>(arr: readonly T[]): T {
  return arr[randInt(0, arr.length - 1)];
}

export function generateMockAlerts(count = 40): Alert[] {
  return Array.from({ length: count }, (_, i) => ({
    id: crypto.randomUUID(),
    timestamp: new Date(Date.now() - i * randInt(8000, 45000)).toISOString(),
    severity: randItem(SEVS),
    type: randItem(TYPES),
    src_ip: randIP(),
    dst_ip: randIP(),
    confidence: parseFloat((Math.random() * 0.45 + 0.55).toFixed(2)),
    mitre_tactic: Math.random() > 0.35 ? randItem(MITRE) : undefined,
    rule_triggered: `SID:${randInt(1000000, 9999999)}`,
  }));
}
