// src/router/AppRouter.tsx
import { HomePage } from "../pages/HomePage";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { RequireAuth } from "../components/auth/RequiredAuth";
import { LoginPage } from "../pages/LoginPage";
import { RegisterPage } from "../pages/RegisterPage";
import { ForgotPasswordPage } from "../pages/ForgotPasswordPage";
import { ResetPasswordPage } from "../pages/ResetPasswordPage";
import { AdminPage } from "../pages/AdminPage";
import { DashboardPage } from "../pages/Dashboard";
import { AlertsPage } from "../pages/AlertsPage";
import { IncidentsPage } from "../pages/IncidentsPage";
import { ForensicsPage } from "../pages/ForensicsPage";
import { ControlPanelPage } from "../pages/ControlPanelPage";
import { HitlPage } from "../pages/HitlPage";
import { ThreatIntelPage } from "../pages/ThreatIntelPage";
import { SignaturesPage } from "../pages/SignaturesPage";
import { CvesPage } from "../pages/CvesPage";
import { ObservabilityPage } from "../pages/ObservabilityPage";
import { SandboxPage } from "../pages/SandboxPage";
import { TimelinePage } from "../pages/alerts/TimelinePage";
import { MapPage } from "../pages/alerts/MapPage";
import { AnomalyPage } from "../pages/alerts/AnamolyPage";

export function AppRouter() {
  return (
    <BrowserRouter>
      <Routes>
        {/* Public */}
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />
        <Route path="/forgot-password" element={<ForgotPasswordPage />} />
        <Route path="/reset-password" element={<ResetPasswordPage />} />

        <Route
          path="/"
          element={
            <RequireAuth>
              <DashboardPage />
            </RequireAuth>
          }
        >
          <Route index element={<HomePage />} />

          {/* Alerts with viz sub-pages */}
          <Route path="alerts" element={<AlertsPage />}>
            <Route path="timeline" element={<TimelinePage />} />
            <Route path="map" element={<MapPage />} />
            <Route path="anomaly" element={<AnomalyPage />} />
          </Route>

          {/* All roles */}
          <Route path="incidents" element={<IncidentsPage />} />
          <Route path="threat-intel" element={<ThreatIntelPage />} />
          <Route path="observability" element={<ObservabilityPage />} />
          <Route path="sandbox" element={<SandboxPage />} />

          {/* Analyst + Admin */}
          <Route
            path="forensics/:id?"
            element={
              <RequireAuth minRole="analyst">
                <ForensicsPage />
              </RequireAuth>
            }
          />
          <Route
            path="hitl"
            element={
              <RequireAuth minRole="analyst">
                <HitlPage />
              </RequireAuth>
            }
          />

          {/* Admin only */}
          <Route
            path="control"
            element={
              <RequireAuth minRole="admin">
                <ControlPanelPage />
              </RequireAuth>
            }
          />
          <Route
            path="signatures"
            element={
              <RequireAuth minRole="admin">
                <SignaturesPage />
              </RequireAuth>
            }
          />
          <Route
            path="cves"
            element={
              <RequireAuth minRole="admin">
                <CvesPage />
              </RequireAuth>
            }
          />
          <Route
            path="admin"
            element={
              <RequireAuth minRole="admin">
                <AdminPage />
              </RequireAuth>
            }
          />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
