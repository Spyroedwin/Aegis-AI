// src/api/mockAuth.ts
// ─────────────────────────────────────────────────────────────
// LOCAL DEV ONLY — remove / tree-shake before production deploy
// Set VITE_USE_MOCK_AUTH=true in your .env.local to activate
// ─────────────────────────────────────────────────────────────

import type { LoginResponse } from "../types/auth";

interface MockUser {
  username: string;
  password: string;
  role: "admin" | "analyst" | "viewer";
  id: string;
}

// Mutable so mockRegister can push new users at runtime
const MOCK_USERS: MockUser[] = [
  {
    username: "admin",
    password: "admin",
    role: "admin",
    id: "00000000-0000-0000-0000-000000000001",
  },
  {
    username: "analyst",
    password: "analyst",
    role: "analyst",
    id: "00000000-0000-0000-0000-000000000002",
  },
  {
    username: "viewer",
    password: "viewer",
    role: "viewer",
    id: "00000000-0000-0000-0000-000000000003",
  },
];

/** Tiny base64url helper — no external dep needed */
function b64url(obj: unknown): string {
  return btoa(JSON.stringify(obj))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/** Builds a fake (unsigned) JWT that the app can decode for the role claim */
function buildFakeJWT(user: MockUser): string {
  const header = b64url({ alg: "HS256", typ: "JWT" });
  const now = Math.floor(Date.now() / 1000);
  const payload = b64url({
    sub: user.id,
    username: user.username,
    role: user.role,
    iat: now,
    exp: now + 8 * 60 * 60, // 8 hours
  });
  const sig = b64url({ mock: true });
  return `${header}.${payload}.${sig}`;
}

export async function mockLogin(
  username: string,
  password: string,
): Promise<LoginResponse> {
  await new Promise((r) => setTimeout(r, 600));

  const user = MOCK_USERS.find(
    (u) => u.username === username && u.password === password,
  );

  if (!user) {
    throw new Error("Invalid credentials");
  }

  return {
    token: buildFakeJWT(user),
    user: {
      id: user.id,
      username: user.username,
      role: user.role,
    },
  };
}

let _nextMockId = 4;

/** Registers a new mock user (viewer role — matches real backend default) */
export async function mockRegister(
  username: string,
  _email: string,
  password: string,
): Promise<void> {
  await new Promise((r) => setTimeout(r, 700));

  if (MOCK_USERS.find((u) => u.username === username)) {
    throw new Error("Username already exists");
  }

  MOCK_USERS.push({
    username,
    password,
    role: "viewer",
    id: `00000000-0000-0000-0000-${String(_nextMockId++).padStart(12, "0")}`,
  });
}

/**
 * Mock forgot-password — always resolves to avoid account enumeration.
 * Real endpoint: POST /auth/forgot-password (to be built on backend)
 */
export async function mockForgotPassword(_email: string): Promise<void> {
  await new Promise((r) => setTimeout(r, 900));
}

export const IS_MOCK_AUTH = import.meta.env.VITE_USE_MOCK_AUTH === "true";
