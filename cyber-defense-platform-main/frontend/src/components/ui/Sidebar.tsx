// src/components/ui/Sidebar.tsx
import { NavLink, useNavigate } from "react-router-dom";
import { useAuth } from "../../context/AuthContext";

interface NavItem {
  path: string;
  label: string;
  minRole?: "analyst" | "admin";
  icon: React.ReactNode;
  group: "detect" | "respond" | "intel" | "system";
}

// ── Custom icons ──
const Icons = {
  alerts: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" />
      <circle cx="12" cy="12" r="3" fill="currentColor" fillOpacity="0.3" />
    </svg>
  ),
  incidents: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <path d="M12 3L3 20h7" />
      <path d="M14 20h7L16 10" />
      <line x1="12" y1="10" x2="12" y2="15" strokeDasharray="2 2" />
      <circle cx="12" cy="17.5" r="1" fill="currentColor" />
    </svg>
  ),
  forensics: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <circle cx="10" cy="10" r="6" />
      <line x1="10" y1="7" x2="10" y2="10" />
      <line x1="7" y1="10" x2="10" y2="10" />
      <circle cx="10" cy="10" r="1.5" fill="currentColor" fillOpacity="0.4" />
      <line x1="14.5" y1="14.5" x2="21" y2="21" strokeWidth="2.5" />
    </svg>
  ),
  sandbox: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <rect x="4" y="4" width="16" height="16" rx="2" strokeDasharray="3 2" />
      <rect x="8" y="8" width="8" height="8" rx="1" />
      <line x1="8" y1="8" x2="4" y2="4" />
      <line x1="16" y1="8" x2="20" y2="4" />
      <line x1="16" y1="16" x2="20" y2="20" />
      <line x1="8" y1="16" x2="4" y2="20" />
    </svg>
  ),
  hitl: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <circle cx="9" cy="7" r="3" />
      <path d="M3 20c0-4 2.7-7 6-7" />
      <circle cx="17" cy="15" r="5" strokeDasharray="2 1.5" />
      <polyline points="14.5 15 16.5 17 19.5 13" />
    </svg>
  ),
  control: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <line x1="4" y1="7" x2="20" y2="7" />
      <line x1="4" y1="12" x2="20" y2="12" />
      <line x1="4" y1="17" x2="20" y2="17" />
      <circle cx="8" cy="7" r="2" fill="currentColor" fillOpacity="0.3" />
      <circle cx="16" cy="12" r="2" fill="currentColor" fillOpacity="0.3" />
      <circle cx="10" cy="17" r="2" fill="currentColor" fillOpacity="0.3" />
    </svg>
  ),
  threatIntel: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3c-2.5 3-4 5.5-4 9s1.5 6 4 9M12 3c2.5 3 4 5.5 4 9s-1.5 6-4 9" />
      <circle cx="12" cy="12" r="2" fill="currentColor" fillOpacity="0.5" />
    </svg>
  ),
  signatures: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <path d="M4 6h4M10 6h2M14 6h2M18 6h2" />
      <path d="M4 10h2M8 10h4M14 10h1M17 10h3" />
      <path d="M4 14h3M9 14h2" />
      <path d="M14 12l4 4-2 4-4-4 2-4z" />
      <line x1="18" y1="16" x2="21" y2="19" />
    </svg>
  ),
  cves: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path
        d="M12 7l-1.5 3.5 2 1-2.5 5"
        strokeWidth="1.5"
        strokeDasharray="1 1"
      />
    </svg>
  ),
  observability: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <polyline points="2 12 6 12 9 4 12 20 15 9 18 14 22 14" />
      <circle cx="6" cy="12" r="1.2" fill="currentColor" />
      <circle cx="18" cy="14" r="1.2" fill="currentColor" />
    </svg>
  ),
  admin: (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <path d="M3 17l3-8 4 5 4-9 4 8" />
      <rect x="3" y="17" width="18" height="3" rx="1" />
      <circle cx="3" cy="9" r="1.5" fill="currentColor" fillOpacity="0.5" />
      <circle cx="21" cy="8" r="1.5" fill="currentColor" fillOpacity="0.5" />
      <circle cx="12" cy="5" r="1.5" fill="currentColor" fillOpacity="0.5" />
    </svg>
  ),
  // Collapse chevrons
  collapseLeft: (
    <svg
      width="13"
      height="13"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.2"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <polyline points="15 18 9 12 15 6" />
    </svg>
  ),
  collapseRight: (
    <svg
      width="13"
      height="13"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.2"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <polyline points="9 18 15 12 9 6" />
    </svg>
  ),
};

const NAV_ITEMS: NavItem[] = [
  { path: "/alerts", label: "Alerts", group: "detect", icon: Icons.alerts },
  {
    path: "/incidents",
    label: "Incidents",
    group: "detect",
    icon: Icons.incidents,
  },
  {
    path: "/forensics",
    label: "Forensics",
    group: "detect",
    minRole: "analyst",
    icon: Icons.forensics,
  },
  { path: "/sandbox", label: "Sandbox", group: "detect", icon: Icons.sandbox },
  {
    path: "/hitl",
    label: "HITL Queue",
    group: "respond",
    minRole: "analyst",
    icon: Icons.hitl,
  },
  {
    path: "/control",
    label: "Control Panel",
    group: "respond",
    minRole: "admin",
    icon: Icons.control,
  },
  {
    path: "/threat-intel",
    label: "Threat Intel",
    group: "intel",
    icon: Icons.threatIntel,
  },
  {
    path: "/signatures",
    label: "Signatures",
    group: "intel",
    minRole: "admin",
    icon: Icons.signatures,
  },
  {
    path: "/cves",
    label: "CVEs",
    group: "intel",
    minRole: "admin",
    icon: Icons.cves,
  },
  {
    path: "/observability",
    label: "Observability",
    group: "system",
    icon: Icons.observability,
  },
  {
    path: "/admin",
    label: "User Management",
    group: "system",
    minRole: "admin",
    icon: Icons.admin,
  },
];

const GROUP_LABELS: Record<NavItem["group"], string> = {
  detect: "Detect",
  respond: "Respond",
  intel: "Intel",
  system: "System",
};
const GROUPS: NavItem["group"][] = ["detect", "respond", "intel", "system"];
const ROLE_RANK: Record<string, number> = { viewer: 0, analyst: 1, admin: 2 };

interface SidebarProps {
  collapsed?: boolean;
  onCollapse?: () => void;
  onNavigate?: () => void;
}

export function Sidebar({
  collapsed = false,
  onCollapse,
  onNavigate,
}: SidebarProps) {
  const { auth, logout } = useAuth();
  const navigate = useNavigate();
  const role = auth?.user.role ?? "viewer";

  function canAccess(minRole?: "analyst" | "admin") {
    if (!minRole) return true;
    return ROLE_RANK[role] >= ROLE_RANK[minRole];
  }

  function handleLogout() {
    logout();
    navigate("/login", { replace: true });
  }
  function handleLogoClick() {
    navigate("/");
    onNavigate?.();
  }

  return (
    <>
      <style>{CSS}</style>
      <aside className={`sb-root ${collapsed ? "sb-collapsed" : ""}`}>
        <div className="sb-noise" aria-hidden="true" />

        {/* ── Logo / header ── */}
        <div className="sb-header">
          <button
            className="sb-logo"
            onClick={handleLogoClick}
            title="Go to dashboard"
          >
            <div className="sb-logo-icon">
              <svg
                width="16"
                height="16"
                viewBox="0 0 24 24"
                fill="none"
                stroke="var(--accent)"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
            </div>
            {!collapsed && (
              <div className="sb-logo-text">
                <span className="sb-logo-name">AEGIS</span>
                <span className="sb-logo-sub">Cyber Defense Platform</span>
              </div>
            )}
          </button>

          {/* Collapse toggle — desktop only */}
          <button
            className="sb-collapse-btn"
            onClick={onCollapse}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {collapsed ? Icons.collapseRight : Icons.collapseLeft}
          </button>
        </div>

        {/* ── Nav ── */}
        <nav className="sb-nav">
          {GROUPS.map((group) => {
            const items = NAV_ITEMS.filter(
              (i) => i.group === group && canAccess(i.minRole),
            );
            if (items.length === 0) return null;
            return (
              <div key={group} className="sb-group">
                {!collapsed && (
                  <div className="sb-group-header">
                    <span className="sb-section-label">
                      {GROUP_LABELS[group]}
                    </span>
                  </div>
                )}
                {collapsed && <div className="sb-group-divider" />}
                {items.map((item) => (
                  <NavLink
                    key={item.path}
                    to={item.path}
                    onClick={onNavigate}
                    title={collapsed ? item.label : undefined}
                    className={({ isActive }) =>
                      `sb-link${isActive ? " sb-link-active" : ""}`
                    }
                  >
                    <span className="sb-link-icon">{item.icon}</span>
                    {!collapsed && (
                      <>
                        <span className="sb-link-label">{item.label}</span>
                        {item.minRole === "admin" && (
                          <span className="sb-badge sb-badge-admin">ADM</span>
                        )}
                        {item.minRole === "analyst" && (
                          <span className="sb-badge sb-badge-analyst">ANL</span>
                        )}
                      </>
                    )}
                  </NavLink>
                ))}
              </div>
            );
          })}
        </nav>

        {/* ── Footer ── */}
        <div className="sb-footer">
          {!collapsed && (
            <div className="sb-user">
              <div className={`sb-user-avatar sb-avatar-${role}`}>
                {(auth?.user.username ?? "O").charAt(0).toUpperCase()}
              </div>
              <div className="sb-user-info">
                <span className="sb-user-name">
                  {auth?.user.username ?? String(auth?.user.id ?? "operator")}
                </span>
                <span className={`sb-user-role sb-role-${role}`}>{role}</span>
              </div>
            </div>
          )}
          {collapsed && (
            <div className={`sb-user-avatar sb-avatar-${role} sb-avatar-solo`}>
              {(auth?.user.username ?? "O").charAt(0).toUpperCase()}
            </div>
          )}
          <button className="sb-logout" onClick={handleLogout} title="Sign out">
            <svg
              width="13"
              height="13"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
              <polyline points="16 17 21 12 16 7" />
              <line x1="21" y1="12" x2="9" y2="12" />
            </svg>
          </button>
        </div>
      </aside>
    </>
  );
}

const CSS = `
.sb-root {
  width: 224px; min-width: 224px;
  height: 100vh;
  background: var(--bg-surface);
  border-right: 1px solid var(--border-mid);
  display: flex; flex-direction: column;
  overflow: hidden;
  position: relative;
  transition: width 0.22s cubic-bezier(0.4,0,0.2,1),
              min-width 0.22s cubic-bezier(0.4,0,0.2,1);
}

.sb-collapsed {
  width: 52px !important;
  min-width: 52px !important;
}

/* Subtle noise/texture overlay */
.sb-noise {
  position: absolute; inset: 0;
  background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 200 200' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='4' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)' opacity='0.03'/%3E%3C/svg%3E");
  pointer-events: none; z-index: 0; opacity: 0.5;
}

.sb-header, .sb-nav, .sb-footer { position: relative; z-index: 1; }

/* ── Header row: logo + collapse button ── */
.sb-header {
  display: flex; align-items: center;
  border-bottom: 1px solid var(--border-mid);
  flex-shrink: 0;
  min-height: 62px;
}

/* Collapsed: stack shield + chevron vertically */
.sb-collapsed .sb-header {
  flex-direction: column;
  justify-content: center;
  gap: 4px;
  padding: 8px 0;
  min-height: 72px;
}

.sb-logo {
  display: flex; align-items: center; gap: 10px;
  padding: 14px 12px;
  flex: 1; min-width: 0;
  background: none; border: none;
  cursor: pointer; text-align: left;
  transition: background 0.2s;
  overflow: hidden;
}
.sb-logo:hover { background: var(--accent-dim); }

/* Collapsed logo: just the icon, centered */
.sb-collapsed .sb-logo {
  flex: none; padding: 0;
  justify-content: center; width: 100%;
  background: none !important;
}
.sb-collapsed .sb-logo:hover .sb-logo-icon {
  background: rgba(0,200,224,0.14);
  box-shadow: 0 0 20px rgba(0,200,224,0.35), 0 0 6px rgba(0,200,224,0.15);
}

.sb-logo-icon {
  width: 34px; height: 34px; flex-shrink: 0;
  background: var(--accent-dim);
  border: 1px solid var(--accent-border);
  border-radius: var(--r-md);
  display: flex; align-items: center; justify-content: center;
  box-shadow: var(--shadow-accent);
  transition: box-shadow 0.2s, background 0.2s;
}
.sb-logo:hover .sb-logo-icon {
  background: rgba(0,200,224,0.14);
  box-shadow: 0 0 20px rgba(0,200,224,0.35), 0 0 6px rgba(0,200,224,0.15);
}

.sb-logo-text { display: flex; flex-direction: column; gap: 2px; overflow: hidden; }
.sb-logo-name {
  font-family: var(--font-display);
  font-size: var(--text-md); font-weight: 800;
  color: var(--text-bright); letter-spacing: 0.08em; line-height: 1;
  white-space: nowrap;
}
.sb-logo-sub {
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.04em; color: var(--text-muted); line-height: 1;
  white-space: nowrap;
}

/* ── Collapse toggle button ── */
.sb-collapse-btn {
  flex-shrink: 0;
  width: 28px; height: 28px;
  margin-right: 8px;
  display: flex; align-items: center; justify-content: center;
  background: none;
  border: 1px solid var(--border-mid);
  border-radius: var(--r-sm);
  color: var(--text-muted);
  cursor: pointer;
  transition: color 0.15s, border-color 0.15s, background 0.15s;
}
.sb-collapse-btn:hover {
  color: var(--accent-text);
  border-color: var(--accent-border);
  background: var(--accent-dim);
}
/* Collapsed: no right margin, naturally centered by parent flex */
.sb-collapsed .sb-collapse-btn {
  margin-right: 0;
}
/* Hide collapse btn on mobile */
@media (max-width: 768px) {
  .sb-collapse-btn { display: none; }
}

/* ── Nav ── */
.sb-nav {
  flex: 1; padding: 8px 6px 6px;
  display: flex; flex-direction: column; gap: 0;
  overflow-y: auto; scrollbar-width: none;
}
.sb-nav::-webkit-scrollbar { display: none; }

.sb-group { margin-bottom: 2px; }

.sb-group-divider {
  height: 1px;
  background: var(--border-subtle);
  margin: 6px 8px;
}

.sb-group-header { padding: 10px 6px 3px; }

.sb-section-label {
  font-family: var(--font-mono);
  font-size: var(--text-xs); font-weight: 500;
  letter-spacing: 0.18em; text-transform: uppercase;
  color: var(--text-muted);
  display: flex; align-items: center; gap: 8px;
}
.sb-section-label::after {
  content: '';
  flex: 1; height: 1px;
  background: var(--border-subtle);
  display: inline-block;
}

/* ── Nav link ── */
.sb-link {
  display: flex; align-items: center; gap: 9px;
  padding: 7px 9px;
  border-radius: var(--r-md); margin-bottom: 1px;
  font-family: var(--font-display);
  font-size: var(--text-sm); font-weight: 500;
  color: var(--text-body);
  text-decoration: none;
  transition: color 0.15s, background 0.15s, border-color 0.15s;
  position: relative;
  border: 1px solid transparent;
  white-space: nowrap;
  overflow: hidden;
}

/* Collapsed: center the icon */
.sb-collapsed .sb-link {
  justify-content: center;
  padding: 8px 0;
}

.sb-link:hover {
  color: var(--text-head);
  background: var(--bg-overlay);
  border-color: var(--border-subtle);
}
.sb-link:hover .sb-link-icon { color: var(--text-head); }

/* ACTIVE */
.sb-link-active {
  color: var(--text-bright) !important;
  background: var(--accent-dim) !important;
  border-color: var(--accent-border) !important;
}
.sb-link-active::before {
  content: '';
  position: absolute; left: -1px; top: 18%; bottom: 18%;
  width: 2px;
  background: var(--accent);
  border-radius: 0 2px 2px 0;
  box-shadow: 0 0 8px var(--accent-glow), 0 0 2px var(--accent);
}
.sb-link-active .sb-link-icon {
  color: var(--accent-text) !important;
  filter: drop-shadow(0 0 3px rgba(0,200,224,0.5)) !important;
}

/* Inactive items always visible; active item is differentiated by accent bar + bg */
.sb-link:not(.sb-link-active) {
  opacity: 0.7;
}
.sb-link:not(.sb-link-active):hover {
  opacity: 1;
}

.sb-link-icon {
  display: flex; align-items: center; flex-shrink: 0;
  color: var(--text-body);
  transition: color 0.15s;
}
.sb-link-label { flex: 1; }

.sb-badge {
  font-family: var(--font-mono); font-size: 11px; font-weight: 500;
  letter-spacing: 0.1em;
  padding: 2px 4px; border-radius: var(--r-sm);
  flex-shrink: 0; line-height: 1.4;
}
.sb-badge-admin   { color: var(--danger);      background: var(--danger-dim);  border: 1px solid var(--danger-border); }
.sb-badge-analyst { color: var(--accent-text); background: var(--accent-dim);  border: 1px solid var(--accent-border); }

/* ── Footer ── */
.sb-footer {
  position: relative; z-index: 1;
  padding: 10px 10px 12px;
  border-top: 1px solid var(--border-mid);
  display: flex; align-items: center; gap: 8px; flex-shrink: 0;
  background: var(--bg-base);
}

.sb-user { display: flex; align-items: center; gap: 8px; flex: 1; min-width: 0; }

.sb-user-avatar {
  width: 30px; height: 30px; border-radius: var(--r-md);
  flex-shrink: 0;
  display: flex; align-items: center; justify-content: center;
  font-family: var(--font-display); font-size: var(--text-sm); font-weight: 700;
  color: var(--bg-base);
}
.sb-avatar-solo { margin: 0 auto; }
.sb-avatar-admin   { background: var(--danger);    box-shadow: var(--shadow-danger); }
.sb-avatar-analyst { background: var(--accent);    box-shadow: var(--shadow-accent); }
.sb-avatar-viewer  { background: var(--text-muted); }

.sb-user-info { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
.sb-user-name {
  font-family: var(--font-display); font-size: var(--text-sm); font-weight: 500;
  color: var(--text-head); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.sb-user-role {
  font-family: var(--font-mono); font-size: var(--text-xs);
  font-weight: 400; letter-spacing: 0.08em;
}
.sb-role-admin   { color: var(--danger); }
.sb-role-analyst { color: var(--accent-text); }
.sb-role-viewer  { color: var(--text-muted); }

.sb-logout {
  background: none; border: 1px solid var(--border-mid); border-radius: var(--r-sm);
  padding: 6px; color: var(--text-muted); cursor: pointer;
  display: flex; align-items: center; justify-content: center;
  transition: color 0.15s, border-color 0.15s, background 0.15s; flex-shrink: 0;
}
.sb-logout:hover {
  color: var(--danger-bright); border-color: var(--danger-border);
  background: var(--danger-dim);
}

@media (max-width: 768px) {
  .sb-root { width: 224px; min-width: 224px; }
}
`;
