// src/api/threatintel.ts
import { BASE_URL, authHeaders } from "./apiClient";

export interface ThreatIntelItem {
  ioc: string;
  ioc_type: "ip" | "domain" | "hash";
  source: string;
  threat_score: number;
  tags: string[];
  seen_in_alerts: string[]; // array of alert UUIDs, matches backend response
}

export async function getThreatIntel(params?: {
  ioc_type?: string;
  source?: string;
  page?: number;
  limit?: number;
}): Promise<{
  data: ThreatIntelItem[];
  total: number;
  page: number;
  pages: number;
}> {
  const query = new URLSearchParams();
  if (params?.ioc_type) query.set("ioc_type", params.ioc_type);
  if (params?.source) query.set("source", params.source);
  if (params?.page) query.set("page", String(params.page));
  if (params?.limit) query.set("limit", String(params.limit));

  const res = await fetch(`${BASE_URL}/threat-intel?${query}`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(`Threat intel fetch failed: ${res.status}`);
  return res.json();
}
