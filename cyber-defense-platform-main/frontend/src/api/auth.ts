// src/api/auth.ts
import type {
  LoginRequest,
  LoginResponse,
  RefreshResponse,
} from "../types/auth";
import { authHeaders, BASE_URL } from "./apiClient";

export async function apiLogin(body: LoginRequest): Promise<LoginResponse> {
  const res = await fetch(`${BASE_URL}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.message ?? `Login failed (${res.status})`);
  }
  return data as LoginResponse;
}

export interface RegisterRequest {
  username: string;
  email: string;
  password: string;
}

export async function apiRegister(body: RegisterRequest): Promise<void> {
  const res = await fetch(`${BASE_URL}/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...body, role: "viewer" }),
  });

  const data = await res.json();
  if (!res.ok) {
    throw new Error(
      data.detail ?? data.message ?? `Registration failed (${res.status})`,
    );
  }
}

// Backend reads the token from Authorization: Bearer header — no body needed.
export async function apiRefresh(): Promise<RefreshResponse> {
  const res = await fetch(`${BASE_URL}/auth/refresh`, {
    method: "POST",
    headers: authHeaders(),
  });

  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.message ?? `Refresh failed (${res.status})`);
  }
  return data as RefreshResponse;
}
