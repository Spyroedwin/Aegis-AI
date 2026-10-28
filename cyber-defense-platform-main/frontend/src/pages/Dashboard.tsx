// src/pages/Dashboard.tsx
import { useState } from "react";
import { Outlet } from "react-router-dom";
import { Sidebar } from "../components/ui/Sidebar";
import { TopBar } from "../components/ui/TopBar";
import { AegisChat } from "../components/ui/AegisChat";

export function DashboardPage() {
  const [sidebarOpen, setSidebarOpen] = useState(false); // mobile drawer
  const [collapsed, setCollapsed] = useState(false); // desktop collapse

  return (
    <>
      <style>{CSS}</style>
      <div className="dp-root">
        {/* mobile overlay */}
        {sidebarOpen && (
          <div className="dp-overlay" onClick={() => setSidebarOpen(false)} />
        )}

        <div
          className={`dp-sidebar ${sidebarOpen ? "dp-sidebar-open" : ""} ${collapsed ? "dp-sidebar-collapsed" : ""}`}
        >
          <Sidebar
            collapsed={collapsed}
            onCollapse={() => setCollapsed((p) => !p)}
            onNavigate={() => setSidebarOpen(false)}
          />
        </div>

        <div className="dp-main">
          <TopBar onMenuClick={() => setSidebarOpen((p) => !p)} />
          <div className="dp-content">
            <Outlet />
          </div>
        </div>

        <AegisChat />
      </div>
    </>
  );
}

const CSS = `
.dp-root {
  display: flex;
  height: 100vh;
  background: var(--bg-base);
  overflow: hidden;
  position: relative;
}

/* ── Desktop sidebar — animates width ── */
.dp-sidebar {
  flex-shrink: 0;
  width: 224px;
  z-index: 50;
  transition: width 0.22s cubic-bezier(0.4,0,0.2,1);
  overflow: hidden;
}
.dp-sidebar-collapsed {
  width: 52px;
}

.dp-main {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-width: 0;
  overflow-y: auto;
  height: 100vh;
}
.dp-content {
  flex: 1;
  min-width: 0;
}

/* ── Mobile: drawer behaviour ── */
@media (max-width: 768px) {
  .dp-sidebar {
    position: fixed;
    top: 0; left: 0; bottom: 0;
    width: 224px !important;          /* always full width on mobile */
    transform: translateX(-100%);
    transition: transform 0.25s ease;
  }
  .dp-sidebar-open {
    transform: translateX(0);
    box-shadow: 4px 0 32px rgba(0,0,0,0.6);
  }
  .dp-overlay {
    position: fixed; inset: 0;
    background: rgba(8,12,20,0.7);
    z-index: 49; backdrop-filter: blur(2px);
  }
}
`;
