// src/api/hitl.ts
//
// Backend resolves approved_by / denied_by from the JWT via current_user.username.
// Frontend only needs to send: approve → { note? }, deny → { reason }
//
// Error envelope note: backend returns { "detail": "..." } (FastAPI default),
// NOT { "message": "..." } (OpenAPI contract). Both are handled below.

import type {
  HitlQueueResponse,
  HitlApproveRequest,
  HitlDenyRequest,
} from "../types/hitl";
import type { ApiId } from "../types/auth";
import { authHeaders, BASE_URL } from "./apiClient";

function extractError(data: unknown, status: number): string {
  if (typeof data === "object" && data !== null) {
    const d = data as Record<string, unknown>;
    // FastAPI default envelope uses "detail"; our contract uses "message"
    return String(d.detail ?? d.message ?? `Request failed (${status})`);
  }
  return `Request failed (${status})`;
}

export async function getHitlQueue(): Promise<HitlQueueResponse> {
  const res = await fetch(`${BASE_URL}/hitl/queue`, {
    headers: authHeaders(),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data as HitlQueueResponse;
}

export async function approveHitlAction(
  id: ApiId,
  payload: HitlApproveRequest = {},
): Promise<{ status: string; action_id: ApiId }> {
  const res = await fetch(`${BASE_URL}/hitl/${id}/approve`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(payload), // { note?: string } — approved_by resolved from JWT
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data;
}

export async function denyHitlAction(
  id: ApiId,
  payload: HitlDenyRequest,
): Promise<{ status: string }> {
  const res = await fetch(`${BASE_URL}/hitl/${id}/deny`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(payload), // { reason: string } — required for audit log
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data;
}
