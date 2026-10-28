// src/api/ai.ts
// POST /ai/training/toggle — admin only
import { authHeaders, BASE_URL } from "./apiClient";

export interface TrainingToggleResponse {
  active: boolean;
  last_retrain: string | null;
  next_retrain: string | null;
}

function extractError(data: unknown, status: number): string {
  if (typeof data === "object" && data !== null) {
    const d = data as Record<string, unknown>;
    return String(d.detail ?? d.message ?? `Request failed (${status})`);
  }
  return `Request failed (${status})`;
}

export async function toggleTraining(
  active: boolean,
): Promise<TrainingToggleResponse> {
  const res = await fetch(`${BASE_URL}/ai/training/toggle`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ active }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data as TrainingToggleResponse;
}
