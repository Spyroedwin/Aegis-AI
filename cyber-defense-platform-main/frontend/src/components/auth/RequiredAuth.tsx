// ─────────────────────────────────────────────
// src/components/auth/RequireAuth.tsx
// Wraps any route that needs authentication.
// Redirects unauthenticated users to /login.
// Optionally enforces a minimum role — renders a 403 screen
// instead of redirecting, so the user knows why access was denied.
// ─────────────────────────────────────────────

import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useAuth } from "../../context/AuthContext";
import { useRole } from "../../hooks/useRole";
import type { UserRole } from "../../types/auth";

interface RequireAuthProps {
  children: ReactNode;
  /**
   * Optional minimum role for this route.
   * If the user is authenticated but below this role, a 403 screen is shown.
   */
  minRole?: UserRole;
}

/**
 * Route guard — wrap any <Route element> that needs auth.
 *
 * @example
 * // In AppRouter.tsx:
 * <Route path="/cves" element={
 *   <RequireAuth minRole="admin"><CvesPage /></RequireAuth>
 * } />
 */
export function RequireAuth({ children, minRole }: RequireAuthProps) {
  const { isAuthenticated } = useAuth();
  const { can } = useRole();
  const location = useLocation();

  // Not logged in — redirect to /login, preserve the attempted path
  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  // Logged in but wrong role
  if (minRole && !can(minRole)) {
    return (
      <div style={styles.wrap}>
        <p style={styles.code}>403</p>
        <p style={styles.msg}>You don't have permission to view this page.</p>
        <p style={styles.sub}>
          This section requires the <strong>{minRole}</strong> role.
        </p>
      </div>
    );
  }

  return <>{children}</>;
}

// Inline styles — no external CSS dependency
const styles = {
  wrap: {
    display: "flex",
    flexDirection: "column" as const,
    alignItems: "center",
    justifyContent: "center",
    height: "100vh",
    gap: "8px",
    fontFamily: "monospace",
    color: "var(--text-muted)",
  },
  code: {
    fontSize: "48px",
    fontWeight: 700,
    color: "var(--danger)",
    lineHeight: 1,
  },
  msg: {
    fontSize: "16px",
    color: "var(--text-head)",
  },
  sub: {
    fontSize: "13px",
    color: "var(--text-muted)",
  },
} as const;
