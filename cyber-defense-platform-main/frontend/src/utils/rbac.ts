// ─────────────────────────────────────────────
// src/utils/rbac.ts
// Role hierarchy helper. Import anywhere you need to gate UI or logic.
// ─────────────────────────────────────────────

import type { UserRole } from "../types/auth";

/** Numeric rank — higher = more access. */
const ROLE_RANK: Record<UserRole, number> = {
  admin: 3,
  analyst: 2,
  viewer: 1,
};

/**
 * Returns true when `userRole` has at least the access level of `minRole`.
 *
 * @example
 * can('admin',   'admin')   // true  — exact match
 * can('analyst', 'analyst') // true  — exact match
 * can('analyst', 'admin')   // false — analyst < admin
 * can('admin',   'viewer')  // true  — admin ≥ viewer
 * can('viewer',  'analyst') // false — viewer < analyst
 */
export function can(
  userRole: UserRole | undefined | null,
  minRole: UserRole,
): boolean {
  if (!userRole) return false;
  return (ROLE_RANK[userRole] ?? 0) >= ROLE_RANK[minRole];
}

/**
 * Convenience set — the roles that are allowed for a given minRole.
 * Useful when you need an explicit allowlist for display logic.
 */
export const ALLOWED_ROLES: Record<UserRole, UserRole[]> = {
  admin: ["admin"],
  analyst: ["admin", "analyst"],
  viewer: ["admin", "analyst", "viewer"],
};
