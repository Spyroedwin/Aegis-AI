// src/api/modelApi.ts
import type { ModelStats } from "../types/model";
import { authHeaders, BASE_URL } from "./apiClient";

export async function getModelStats(): Promise<ModelStats> {
  const res = await fetch(`${BASE_URL}/model/stats`, {
    headers: authHeaders(),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(
      (err as { message?: string }).message ??
        `Failed to fetch model stats (${res.status})`,
    );
  }
  return res.json() as Promise<ModelStats>;
}
