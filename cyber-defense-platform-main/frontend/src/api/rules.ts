// src/api/rules.ts
import type { RuleListResponse } from "../types/rules";
import type { ApiId } from "../types/auth";
import { authHeaders, BASE_URL } from "./apiClient";

function extractError(data: unknown, status: number): string {
  if (typeof data === "object" && data !== null) {
    const d = data as Record<string, unknown>;
    return String(d.detail ?? d.message ?? `Request failed (${status})`);
  }
  return `Request failed (${status})`;
}

export async function getRules(): Promise<RuleListResponse> {
  const res = await fetch(`${BASE_URL}/rules`, { headers: authHeaders() });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data as RuleListResponse;
}

export async function toggleRule(
  id: ApiId,
  enabled: boolean,
): Promise<{ id: ApiId; enabled: boolean }> {
  const res = await fetch(`${BASE_URL}/rules/${id}/toggle`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ enabled }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data;
}
