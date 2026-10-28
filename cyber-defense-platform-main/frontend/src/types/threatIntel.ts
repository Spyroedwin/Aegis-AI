// src/types/threatIntel.ts
export type IOCType = "ip" | "domain" | "hash";
export type TISource = "virustotal" | "abuseipdb" | "shodan";

export interface ThreatIntelItem {
  ioc: string;
  ioc_type: IOCType;
  source: TISource;
  threat_score: number; // 0–100
  tags: string[];
  seen_in_alerts: string[]; // alert UUIDs
  fetched_at: string; // ISO 8601
}
