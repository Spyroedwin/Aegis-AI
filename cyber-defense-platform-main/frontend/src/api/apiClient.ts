// src/api/apiClient.ts
// ─────────────────────────────────────────────────────────────
// Tiny shared helper so API files can grab the token without
// importing React context (which can't be used outside components).
//
// Usage:
//   In AuthContext.tsx → call setTokenRef(token) after login / refresh
//   In any api/*.ts   → call getToken() to get the current token
// ─────────────────────────────────────────────────────────────

let _token: string | null = null;

export function setTokenRef(token: string | null): void {
  _token = token;
}

export function getToken(): string | null {
  return _token;
}

export function authHeaders(): HeadersInit {
  return _token
    ? { "Content-Type": "application/json", Authorization: `Bearer ${_token}` }
    : { "Content-Type": "application/json" };
}

export const BASE_URL =
  import.meta.env.VITE_API_URL ?? "https://api.farhaankhan.dev/v1";

export const BASE_WS =
  import.meta.env.VITE_WS_URL ?? "wss://api.farhaankhan.dev/v1";
