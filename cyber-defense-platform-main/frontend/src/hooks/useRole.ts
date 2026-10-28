// ─────────────────────────────────────────────
// src/hooks/useRole.ts
// Thin convenience wrapper around useAuth().
// Gives every component easy access to the current role
// and the can() helper without importing both separately.
// ─────────────────────────────────────────────

import { useAuth } from "../context/AuthContext";
import { can } from "../utils/rbac";
import type { UserRole } from "../types/auth";

interface UseRoleReturn {
  /** Current role — undefined when logged out. */
  role: UserRole | undefined;
  /**
   * Returns true when the current user has at least `minRole` access.
   *
   * @example
   * const { can } = useRole();
   * if (can('admin')) { ... }       // admin only
   * if (can('analyst')) { ... }     // admin + analyst
   */
  can: (minRole: UserRole) => boolean;
  isAdmin: boolean;
  isAnalyst: boolean;
  isViewer: boolean;
}

export function useRole(): UseRoleReturn {
  const { auth } = useAuth();
  const role = auth?.user.role;

  return {
    role,
    can: (minRole: UserRole) => can(role, minRole),
    isAdmin: role === "admin",
    isAnalyst: role === "analyst",
    isViewer: role === "viewer",
  };
}
