// ─────────────────────────────────────────────
// src/components/auth/GatedButton.tsx
// Renders null when the current user's role is below minRole.
// Use this for every admin/analyst-only action button.
// ─────────────────────────────────────────────

import type { ButtonHTMLAttributes, ReactNode } from "react";
import { useRole } from "../../hooks/useRole";
import type { UserRole } from "../../types/auth";

interface GatedButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  /**
   * Minimum role required to see and interact with this button.
   * Defaults to 'viewer' (always visible when authenticated).
   */
  minRole?: UserRole;
  children: ReactNode;
}

/**
 * A drop-in replacement for <button> that hides itself entirely
 * when the current user doesn't have the required role.
 *
 * @example
 * // Visible to admin only
 * <GatedButton minRole="admin" onClick={handlePatch}>Patch CVE</GatedButton>
 *
 * // Visible to admin + analyst
 * <GatedButton minRole="analyst" onClick={handleApprove}>Approve</GatedButton>
 */
export function GatedButton({
  minRole = "viewer",
  children,
  ...rest
}: GatedButtonProps) {
  const { can } = useRole();

  // Return null — not disabled — so the element is absent from the DOM.
  // Backend still enforces the rule; this is purely a UX improvement.
  if (!can(minRole)) return null;

  return <button {...rest}>{children}</button>;
}
