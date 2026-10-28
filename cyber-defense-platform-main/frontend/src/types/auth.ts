// ─────────────────────────────────────────────
// src/types/auth.ts
// ─────────────────────────────────────────────
// NOTE: Backend currently returns integer IDs (SQLite auto-increment).
// ApiId covers both until the backend migrates to UUIDs.
// ─────────────────────────────────────────────

export type ApiId = string | number;

export type UserRole = "admin" | "analyst" | "viewer";

export interface AuthUser {
  id: ApiId;
  username: string; // backend JWT sub claim is username
  role: UserRole;
}

export interface AuthState {
  token: string;
  user: AuthUser;
}

// POST /auth/login  — request body
export interface LoginRequest {
  username: string;
  password: string;
}

// POST /auth/login  — response body
export interface LoginResponse {
  token: string;
  user: AuthUser;
}

// POST /auth/refresh — no request body needed.
// Backend reads the token from the Authorization: Bearer header.
// Just call the endpoint with authHeaders() and no body.

// POST /auth/refresh  — response body
export interface RefreshResponse {
  token: string;
  user: AuthUser;
}

// Standard error envelope used by all 4xx / 5xx responses
export interface ApiError {
  error: string; // machine key  e.g. "unauthorized"
  message: string; // human text   e.g. "JWT token is expired"
  status: number; // HTTP status  e.g. 401
}
