// src/api/signatures.ts
import type { SignatureListResponse } from "../types/signature";
import type { ApiId } from "../types/auth";
import { authHeaders, BASE_URL } from "./apiClient";

function extractError(data: unknown, status: number): string {
  if (typeof data === "object" && data !== null) {
    const d = data as Record<string, unknown>;
    return String(d.detail ?? d.message ?? `Request failed (${status})`);
  }
  return `Request failed (${status})`;
}

export async function getSignatures(
  status?: "pending" | "approved" | "rejected" | "active",
): Promise<SignatureListResponse> {
  const params = status ? `?status=${status}` : "";
  const res = await fetch(`${BASE_URL}/signatures${params}`, {
    headers: authHeaders(),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data as SignatureListResponse;
}

export async function approveSignature(id: ApiId): Promise<{ status: string }> {
  const res = await fetch(`${BASE_URL}/signatures/${id}/approve`, {
    method: "POST",
    headers: authHeaders(),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data;
}

export async function rejectSignature(
  id: ApiId,
  reason?: string,
): Promise<{ status: string }> {
  const res = await fetch(`${BASE_URL}/signatures/${id}/reject`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ reason }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data;
}
