// src/pages/AdminPage.tsx
import { useState, useEffect, useCallback, useRef } from "react";
import { useAuth } from "../context/AuthContext";
import { BASE_URL, authHeaders } from "../api/apiClient";

// ── types ────────────────────────────────────────────────────

interface ManagedUser {
  id: number;
  username: string;
  email: string;
  role: "admin" | "analyst" | "viewer";
  is_active: boolean;
  created_at: string;
}

type Role = "admin" | "analyst" | "viewer";

// ── api helpers ──────────────────────────────────────────────

async function verifyMaster(password: string): Promise<boolean> {
  if (!password) return false;
  const res = await fetch(`${BASE_URL}/admin/verify-master`, {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({ master_password: password }),
  });
  return res.ok;
}

async function fetchUsers(): Promise<ManagedUser[]> {
  const res = await fetch(`${BASE_URL}/admin/users`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error("Failed to fetch users");
  return res.json();
}

async function changeRole(
  userId: number,
  role: Role,
  masterPwd: string,
): Promise<ManagedUser> {
  const res = await fetch(`${BASE_URL}/admin/users/${userId}/role`, {
    method: "PATCH",
    headers: {
      ...authHeaders(),
      "Content-Type": "application/json",
      "X-Master-Password": masterPwd,
    },
    body: JSON.stringify({ role }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.detail ?? "Failed to change role");
  return data;
}

async function deleteUser(userId: number, masterPwd: string): Promise<void> {
  const res = await fetch(`${BASE_URL}/admin/users/${userId}`, {
    method: "DELETE",
    headers: { ...authHeaders(), "X-Master-Password": masterPwd },
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.detail ?? "Failed to delete user");
}

async function changeMasterPassword(
  current: string,
  next: string,
): Promise<void> {
  const res = await fetch(`${BASE_URL}/admin/change-master-password`, {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({
      current_master_password: current,
      new_master_password: next,
    }),
  });
  const data = await res.json();
  if (!res.ok)
    throw new Error(data.detail ?? "Failed to change master password");
}

// ── component ────────────────────────────────────────────────

export function AdminPage() {
  const { auth } = useAuth();
  const pwdRef = useRef<HTMLInputElement>(null);

  // master password gate — starts LOCKED, never auto-unlocks
  const [unlocked, setUnlocked] = useState(false);
  const [masterInput, setMasterInput] = useState("");
  const [gateError, setGateError] = useState("");
  const [gateLoading, setGateLoading] = useState(false);

  // users
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [loading, setLoading] = useState(false);
  const [toast, setToast] = useState<{ msg: string; ok: boolean } | null>(null);

  // modals
  const [showChangeMaster, setShowChangeMaster] = useState(false);
  const [changeMasterForm, setChangeMasterForm] = useState({
    current: "",
    next: "",
    confirm: "",
  });
  const [changeMasterErr, setChangeMasterErr] = useState("");
  const [changeMasterOk, setChangeMasterOk] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<ManagedUser | null>(null);

  // role change in-progress per user
  const [roleChanging, setRoleChanging] = useState<number | null>(null);

  useEffect(() => {
    // focus password field on mount
    setTimeout(() => pwdRef.current?.focus(), 100);
  }, []);

  const showToast = (msg: string, ok = true) => {
    setToast({ msg, ok });
    setTimeout(() => setToast(null), 3200);
  };

  const loadUsers = useCallback(async () => {
    setLoading(true);
    try {
      setUsers(await fetchUsers());
    } catch (e) {
      showToast(e instanceof Error ? e.message : "Error loading users", false);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (unlocked) loadUsers();
  }, [unlocked, loadUsers]);

  // ── gate ──
  async function handleGateSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!masterInput.trim()) {
      setGateError("Enter the master password");
      return;
    }
    setGateError("");
    setGateLoading(true);
    try {
      const ok = await verifyMaster(masterInput);
      if (ok) setUnlocked(true);
      else {
        setGateError("Incorrect master password");
        setMasterInput("");
      }
    } catch {
      setGateError("Verification failed — check backend");
    } finally {
      setGateLoading(false);
    }
  }

  // ── role change ──
  async function handleRoleChange(user: ManagedUser, role: Role) {
    setRoleChanging(user.id);
    try {
      const updated = await changeRole(user.id, role, masterInput);
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      showToast(`${user.username} promoted to ${role}`);
    } catch (e) {
      showToast(e instanceof Error ? e.message : "Error", false);
    } finally {
      setRoleChanging(null);
    }
  }

  // ── delete ──
  async function handleDelete(user: ManagedUser) {
    try {
      await deleteUser(user.id, masterInput);
      setUsers((prev) => prev.filter((u) => u.id !== user.id));
      showToast(`${user.username} removed`);
    } catch (e) {
      showToast(e instanceof Error ? e.message : "Error", false);
    } finally {
      setConfirmDelete(null);
    }
  }

  // ── change master pwd ──
  async function handleChangeMaster(e: React.FormEvent) {
    e.preventDefault();
    setChangeMasterErr("");
    if (changeMasterForm.next !== changeMasterForm.confirm) {
      setChangeMasterErr("Passwords do not match");
      return;
    }
    if (changeMasterForm.next.length < 8) {
      setChangeMasterErr("At least 8 characters");
      return;
    }
    try {
      await changeMasterPassword(
        changeMasterForm.current,
        changeMasterForm.next,
      );
      setMasterInput(changeMasterForm.next);
      setChangeMasterOk(true);
      setTimeout(() => {
        setShowChangeMaster(false);
        setChangeMasterOk(false);
        setChangeMasterForm({ current: "", next: "", confirm: "" });
      }, 1800);
      showToast("Master password updated");
    } catch (e) {
      setChangeMasterErr(e instanceof Error ? e.message : "Error");
    }
  }

  const roleMeta = {
    admin: { cls: "ap-badge-admin", label: "Admin", dot: "ap-dot-admin" },
    analyst: {
      cls: "ap-badge-analyst",
      label: "Analyst",
      dot: "ap-dot-analyst",
    },
    viewer: { cls: "ap-badge-viewer", label: "Viewer", dot: "ap-dot-viewer" },
  };

  const userCount = users.length;
  const adminCount = users.filter((u) => u.role === "admin").length;
  const analystCount = users.filter((u) => u.role === "analyst").length;
  const viewerCount = users.filter((u) => u.role === "viewer").length;

  return (
    <>
      <style>{CSS}</style>
      <div className="ap-root">
        {/* ── TOAST ── */}
        {toast && (
          <div
            className={`ap-toast ${toast.ok ? "ap-toast-ok" : "ap-toast-err"}`}
          >
            {toast.ok ? "✓" : "⚠"} {toast.msg}
          </div>
        )}

        {/* ── PAGE HEADER ── */}
        <div className="ap-page-header">
          <div className="ap-page-header-left">
            <div className="ap-page-icon">
              <svg
                width="18"
                height="18"
                viewBox="0 0 24 24"
                fill="none"
                stroke="var(--danger)"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M3 17l3-8 4 5 4-9 4 8" />
                <rect x="3" y="17" width="18" height="3" rx="1" />
              </svg>
            </div>
            <div>
              <h1 className="ap-page-title">User Management</h1>
              <p className="ap-page-sub">
                Master-gated operator control · Admin only
              </p>
            </div>
          </div>
          {unlocked && (
            <button
              className="ap-change-master-btn"
              onClick={() => setShowChangeMaster(true)}
            >
              <svg
                width="12"
                height="12"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <rect x="3" y="11" width="18" height="11" rx="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
              Change Master Password
            </button>
          )}
        </div>

        {!unlocked ? (
          /* ── GATE SCREEN ── */
          <div className="ap-gate-screen">
            <div className="ap-gate-card">
              <span className="ap-cor ap-ctl" />
              <span className="ap-cor ap-ctr" />
              <span className="ap-cor ap-cbl" />
              <span className="ap-cor ap-cbr" />

              <div className="ap-gate-glow" />

              <div className="ap-gate-icon-wrap">
                <svg
                  width="26"
                  height="26"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="var(--danger)"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <rect x="3" y="11" width="18" height="11" rx="2" />
                  <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                  <circle
                    cx="12"
                    cy="16"
                    r="1.5"
                    fill="var(--danger)"
                    fillOpacity="0.6"
                  />
                </svg>
              </div>

              <h2 className="ap-gate-title">Restricted Access</h2>
              <p className="ap-gate-sub">
                This panel is protected by a master password.
                <br />
                Only authorised admins may proceed.
              </p>

              <form onSubmit={handleGateSubmit} noValidate>
                <div className="ap-gate-field">
                  <label htmlFor="gate-pwd">Master Password</label>
                  <input
                    ref={pwdRef}
                    id="gate-pwd"
                    type="password"
                    placeholder="••••••••••••"
                    autoComplete="off"
                    value={masterInput}
                    onChange={(e) => {
                      setMasterInput(e.target.value);
                      setGateError("");
                    }}
                    required
                  />
                </div>
                {gateError && <p className="ap-gate-error">⚠ {gateError}</p>}
                <button
                  className="ap-gate-btn"
                  type="submit"
                  disabled={gateLoading}
                >
                  {gateLoading && <span className="ap-spinner" />}
                  {gateLoading ? "Verifying…" : "Unlock Panel →"}
                </button>
              </form>

              <p className="ap-gate-hint">
                <svg
                  width="11"
                  height="11"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  style={{ flexShrink: 0 }}
                >
                  <circle cx="12" cy="12" r="10" />
                  <line x1="12" y1="8" x2="12" y2="12" />
                  <line x1="12" y1="16" x2="12.01" y2="16" />
                </svg>
                Set via <code>MASTER_PASSWORD</code> in backend{" "}
                <code>.env</code>
              </p>
            </div>
          </div>
        ) : (
          /* ── UNLOCKED PANEL ── */
          <div className="ap-panel">
            {/* stats row */}
            <div className="ap-stats-row">
              <div className="ap-stat-card">
                <span className="ap-stat-val">{userCount}</span>
                <span className="ap-stat-label">Total Operators</span>
              </div>
              <div className="ap-stat-card">
                <span className="ap-stat-val ap-val-admin">{adminCount}</span>
                <span className="ap-stat-label">Admins</span>
              </div>
              <div className="ap-stat-card">
                <span className="ap-stat-val ap-val-analyst">
                  {analystCount}
                </span>
                <span className="ap-stat-label">Analysts</span>
              </div>
              <div className="ap-stat-card">
                <span className="ap-stat-val ap-val-viewer">{viewerCount}</span>
                <span className="ap-stat-label">Viewers</span>
              </div>
            </div>

            {/* table header */}
            <div className="ap-section-header">
              <p className="ap-section-title">Operator Roster</p>
              <button
                className="ap-refresh-btn"
                onClick={loadUsers}
                disabled={loading}
              >
                {loading ? "Loading…" : "↻ Refresh"}
              </button>
            </div>

            {/* user cards */}
            <div className="ap-user-list">
              {users.map((user) => {
                const isSelf = user.username === auth?.user.username;
                const meta = roleMeta[user.role];
                return (
                  <div
                    key={user.id}
                    className={`ap-user-card ${isSelf ? "ap-user-card-self" : ""}`}
                  >
                    {/* avatar */}
                    <div className={`ap-avatar ap-avatar-${user.role}`}>
                      {user.username.slice(0, 2).toUpperCase()}
                    </div>

                    {/* info */}
                    <div className="ap-user-info">
                      <div className="ap-user-name-row">
                        <span className="ap-user-name">{user.username}</span>
                        {isSelf && <span className="ap-you-tag">you</span>}
                        <span className={`ap-role-badge ${meta.cls}`}>
                          <span className={`ap-dot ${meta.dot}`} />
                          {meta.label}
                        </span>
                      </div>
                      <span className="ap-user-email">{user.email}</span>
                      <span className="ap-user-joined">
                        Joined{" "}
                        {new Date(user.created_at).toLocaleDateString("en-GB", {
                          day: "numeric",
                          month: "short",
                          year: "numeric",
                        })}
                      </span>
                    </div>

                    {/* actions */}
                    <div className="ap-user-actions">
                      <select
                        className="ap-role-select"
                        value={user.role}
                        disabled={isSelf || roleChanging === user.id}
                        onChange={(e) =>
                          handleRoleChange(user, e.target.value as Role)
                        }
                        title={
                          isSelf ? "Cannot change your own role" : "Change role"
                        }
                      >
                        <option value="viewer">Viewer</option>
                        <option value="analyst">Analyst</option>
                        <option value="admin">Admin</option>
                      </select>

                      {!isSelf && (
                        <button
                          className="ap-delete-btn"
                          onClick={() => setConfirmDelete(user)}
                          title="Delete user"
                        >
                          <svg
                            width="15"
                            height="15"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            strokeWidth="2"
                            strokeLinecap="round"
                            strokeLinejoin="round"
                          >
                            <polyline points="3 6 5 6 21 6" />
                            <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
                            <path d="M10 11v6M14 11v6M9 6V4h6v2" />
                          </svg>
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}

              {users.length === 0 && !loading && (
                <div className="ap-empty">No operators found</div>
              )}
            </div>
          </div>
        )}

        {/* ── DELETE CONFIRM MODAL ── */}
        {confirmDelete && (
          <div className="ap-overlay" onClick={() => setConfirmDelete(null)}>
            <div className="ap-modal" onClick={(e) => e.stopPropagation()}>
              <span className="ap-cor ap-ctl" />
              <span className="ap-cor ap-ctr" />
              <span className="ap-cor ap-cbl" />
              <span className="ap-cor ap-cbr" />
              <div className="ap-modal-warn-icon">
                <svg
                  width="22"
                  height="22"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="var(--danger)"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <polyline points="3 6 5 6 21 6" />
                  <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
                  <path d="M9 6V4h6v2" />
                </svg>
              </div>
              <p className="ap-modal-title">Delete Operator?</p>
              <p className="ap-modal-sub">
                <strong>{confirmDelete.username}</strong> will be permanently
                removed.
                <br />
                This cannot be undone.
              </p>
              <div className="ap-modal-actions">
                <button
                  className="ap-modal-cancel"
                  onClick={() => setConfirmDelete(null)}
                >
                  Cancel
                </button>
                <button
                  className="ap-modal-confirm"
                  onClick={() => handleDelete(confirmDelete)}
                >
                  Delete
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ── CHANGE MASTER PASSWORD MODAL ── */}
        {showChangeMaster && (
          <div
            className="ap-overlay"
            onClick={() => setShowChangeMaster(false)}
          >
            <div
              className="ap-modal ap-modal-wide"
              onClick={(e) => e.stopPropagation()}
            >
              <span className="ap-cor ap-ctl" />
              <span className="ap-cor ap-ctr" />
              <span className="ap-cor ap-cbl" />
              <span className="ap-cor ap-cbr" />
              <p className="ap-modal-title">Change Master Password</p>
              {changeMasterOk ? (
                <p className="ap-modal-success">
                  ✓ Master password updated successfully
                </p>
              ) : (
                <form onSubmit={handleChangeMaster} noValidate>
                  {(["current", "next", "confirm"] as const).map((field, i) => (
                    <div className="ap-gate-field" key={field}>
                      <label>
                        {
                          [
                            "Current Master Password",
                            "New Master Password",
                            "Confirm New Password",
                          ][i]
                        }
                      </label>
                      <input
                        type="password"
                        placeholder="••••••••"
                        value={changeMasterForm[field]}
                        onChange={(e) =>
                          setChangeMasterForm((p) => ({
                            ...p,
                            [field]: e.target.value,
                          }))
                        }
                        required
                      />
                    </div>
                  ))}
                  {changeMasterErr && (
                    <p className="ap-gate-error">⚠ {changeMasterErr}</p>
                  )}
                  <div className="ap-modal-actions">
                    <button
                      type="button"
                      className="ap-modal-cancel"
                      onClick={() => setShowChangeMaster(false)}
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      className="ap-modal-confirm ap-modal-confirm-accent"
                    >
                      Update Password →
                    </button>
                  </div>
                </form>
              )}
            </div>
          </div>
        )}
      </div>
    </>
  );
}

const CSS = `
/* ── ROOT ── */
.ap-root {
  padding: clamp(24px, 2.5vw, 44px);
  max-width: 860px;
  position: relative;
  min-height: 80vh;
}

/* ── TOAST ── */
.ap-toast {
  position: fixed; bottom: 28px; right: 28px; z-index: 9999;
  font-family: var(--font-mono); font-size: 13px; letter-spacing: 0.06em;
  padding: 12px 20px; border-radius: 2px; border: 1px solid;
  animation: apFadeUp 0.25s ease both;
  box-shadow: 0 4px 24px rgba(0,0,0,0.3);
}
.ap-toast-ok  { color: var(--accent); border-color: rgba(0,212,232,0.35); background: rgba(8,12,20,0.95); }
.ap-toast-err { color: var(--danger); border-color: rgba(224,60,82,0.35); background: rgba(8,12,20,0.95); }

@keyframes apFadeUp {
  from { opacity: 0; transform: translateY(10px); }
  to   { opacity: 1; transform: translateY(0); }
}

/* ── PAGE HEADER ── */
.ap-page-header {
  display: flex; align-items: center; justify-content: space-between;
  margin-bottom: 36px; flex-wrap: wrap; gap: 16px;
}
.ap-page-header-left { display: flex; align-items: center; gap: 16px; }
.ap-page-icon {
  width: 52px; height: 52px;
  background: rgba(224,60,82,0.08);
  border: 1px solid rgba(224,60,82,0.25);
  border-radius: 2px;
  display: flex; align-items: center; justify-content: center;
  flex-shrink: 0;
}
.ap-page-title {
  font-family: var(--font-sans); font-size: clamp(20px, 1.6vw, 26px);
  font-weight: 700; color: var(--text-head); margin: 0 0 4px;
}
.ap-page-sub {
  font-family: var(--font-mono); font-size: 11px;
  color: var(--text-muted); letter-spacing: 0.07em; margin: 0;
}
.ap-change-master-btn {
  display: flex; align-items: center; gap: 7px;
  font-family: var(--font-mono); font-size: 11px;
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--text-muted); background: none;
  border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 10px 16px; cursor: pointer;
  transition: color 0.15s, border-color 0.15s;
}
.ap-change-master-btn:hover { color: var(--accent); border-color: rgba(0,212,232,0.3); }

/* ── GATE SCREEN ── */
.ap-gate-screen {
  display: flex; justify-content: center; padding-top: 60px;
}
.ap-gate-card {
  position: relative; width: min(100%, 460px);
  background: var(--bg-surface);
  border: 1px solid rgba(224,60,82,0.25);
  border-radius: 2px;
  padding: 52px 44px 40px;
  display: flex; flex-direction: column; align-items: center;
  text-align: center;
  animation: apFadeUp 0.4s ease both;
  overflow: hidden;
}
.ap-gate-glow {
  position: absolute; top: -80px; left: 50%; transform: translateX(-50%);
  width: 280px; height: 280px;
  background: var(--danger); border-radius: 50%;
  filter: blur(80px); opacity: 0.07; pointer-events: none;
}
.ap-gate-icon-wrap {
  width: 72px; height: 72px;
  background: rgba(224,60,82,0.08);
  border: 1px solid rgba(224,60,82,0.25);
  border-radius: 50%;
  display: flex; align-items: center; justify-content: center;
  margin-bottom: 22px;
  animation: apPop 0.5s cubic-bezier(0.34,1.56,0.64,1) both;
}
@keyframes apPop {
  from { transform: scale(0.5); opacity: 0; }
  to   { transform: scale(1); opacity: 1; }
}
.ap-gate-title {
  font-family: var(--font-sans); font-size: 24px; font-weight: 700;
  color: var(--text-head); margin: 0 0 10px;
}
.ap-gate-sub {
  font-family: var(--font-mono); font-size: 12px;
  color: var(--text-muted); line-height: 1.7; margin: 0 0 32px;
}
.ap-gate-field { width: 100%; margin-bottom: 18px; text-align: left; }
.ap-gate-field label {
  display: block; font-family: var(--font-mono);
  font-size: 12px; letter-spacing: 0.15em; text-transform: uppercase;
  color: var(--text-muted); margin-bottom: 8px;
}
.ap-gate-field input {
  width: 100%; background: rgba(224,60,82,0.03);
  border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 14px 16px; font-family: var(--font-mono);
  font-size: 15px; color: var(--text-head); outline: none;
  caret-color: var(--danger); transition: border-color 0.2s, box-shadow 0.2s;
  box-sizing: border-box;
}
.ap-gate-field input:focus {
  border-color: rgba(224,60,82,0.5);
  box-shadow: 0 0 0 3px rgba(224,60,82,0.08);
}
.ap-gate-field input::placeholder { color: var(--text-soft); }
.ap-gate-error {
  font-family: var(--font-mono); font-size: 12px; color: var(--danger);
  margin: 0 0 14px; padding: 9px 12px;
  border: 1px solid rgba(224,60,82,0.2); border-radius: 2px;
  background: rgba(224,60,82,0.05); width: 100%; box-sizing: border-box;
  text-align: left;
}
.ap-gate-btn {
  width: 100%; padding: 15px;
  background: var(--danger); color: #fff;
  font-family: var(--font-mono); font-size: 12px;
  font-weight: 700; letter-spacing: 0.15em; text-transform: uppercase;
  border: none; border-radius: 2px; cursor: pointer;
  transition: opacity 0.2s, box-shadow 0.2s;
  display: flex; align-items: center; justify-content: center; gap: 7px;
}
.ap-gate-btn:hover:not(:disabled) { opacity: 0.9; box-shadow: 0 0 28px rgba(224,60,82,0.35); }
.ap-gate-btn:disabled { opacity: 0.4; cursor: not-allowed; }
.ap-gate-hint {
  display: flex; align-items: center; gap: 6px;
  font-family: var(--font-mono); font-size: 12px; color: var(--text-muted);
  margin-top: 20px; letter-spacing: 0.04em;
}
.ap-gate-hint code {
  font-family: var(--font-mono); color: var(--accent);
  background: rgba(0,212,232,0.07); padding: 1px 5px; border-radius: 2px;
}

/* ── SPINNER ── */
.ap-spinner {
  display: inline-block; width: 11px; height: 11px;
  border: 2px solid rgba(255,255,255,0.25);
  border-top-color: #fff; border-radius: 50%;
  animation: apSpin 0.65s linear infinite;
}
@keyframes apSpin { to { transform: rotate(360deg); } }

/* ── CORNER ACCENTS ── */
.ap-cor { position: absolute; width: 12px; height: 12px; border-style: solid; }
.ap-ctl { top:-1px; left:-1px;   border-color: rgba(224,60,82,0.4); border-width: 1px 0 0 1px; }
.ap-ctr { top:-1px; right:-1px;  border-color: rgba(224,60,82,0.4); border-width: 1px 1px 0 0; }
.ap-cbl { bottom:-1px; left:-1px;  border-color: rgba(224,60,82,0.4); border-width: 0 0 1px 1px; }
.ap-cbr { bottom:-1px; right:-1px; border-color: rgba(224,60,82,0.4); border-width: 0 1px 1px 0; }

/* ── STATS ROW ── */
.ap-stats-row {
  display: grid; grid-template-columns: repeat(4,1fr); gap: 14px;
  margin-bottom: 32px;
}
.ap-stat-card {
  background: var(--bg-surface); border: 1px solid var(--border-subtle);
  border-radius: 2px; padding: 20px 20px 16px;
  display: flex; flex-direction: column; gap: 6px;
}
.ap-stat-val {
  font-family: var(--font-sans); font-size: 32px; font-weight: 700;
  color: var(--text-head); line-height: 1;
}
.ap-val-admin   { color: var(--danger); }
.ap-val-analyst { color: var(--accent); }
.ap-val-viewer  { color: var(--text-muted); }
.ap-stat-label {
  font-family: var(--font-mono); font-size: 12px;
  letter-spacing: 0.12em; text-transform: uppercase; color: var(--text-muted);
}

/* ── SECTION HEADER ── */
.ap-section-header {
  display: flex; align-items: center; justify-content: space-between;
  margin-bottom: 14px;
}
.ap-section-title {
  font-family: var(--font-mono); font-size: 11px;
  letter-spacing: 0.14em; text-transform: uppercase; color: var(--text-muted);
  margin: 0;
}
.ap-refresh-btn {
  font-family: var(--font-mono); font-size: 11px; color: var(--text-muted);
  background: none; border: 1px solid var(--border-subtle); border-radius: 2px;
  padding: 6px 14px; cursor: pointer;
  transition: color 0.15s, border-color 0.15s;
}
.ap-refresh-btn:hover { color: var(--accent); border-color: rgba(0,212,232,0.3); }

/* ── USER CARDS ── */
.ap-user-list { display: flex; flex-direction: column; gap: 10px; }
.ap-user-card {
  display: flex; align-items: center; gap: 18px;
  background: var(--bg-surface); border: 1px solid var(--border-subtle);
  border-radius: 2px; padding: 20px 22px;
  transition: border-color 0.2s, background 0.2s;
  animation: apFadeUp 0.3s ease both;
}
.ap-user-card:hover { border-color: rgba(0,212,232,0.15); background: rgba(0,212,232,0.015); }
.ap-user-card-self { border-color: rgba(0,212,232,0.2); background: rgba(0,212,232,0.025); }

/* avatar */
.ap-avatar {
  width: 46px; height: 46px; border-radius: 2px;
  display: flex; align-items: center; justify-content: center;
  font-family: var(--font-sans); font-size: 15px; font-weight: 700;
  flex-shrink: 0; letter-spacing: 0.03em;
}
.ap-avatar-admin   { background: rgba(224,60,82,0.12);  color: var(--danger);   border: 1px solid rgba(224,60,82,0.25); }
.ap-avatar-analyst { background: rgba(0,212,232,0.1);   color: var(--accent);   border: 1px solid rgba(0,212,232,0.2); }
.ap-avatar-viewer  { background: rgba(74,90,122,0.15);  color: var(--text-muted); border: 1px solid var(--border-subtle); }

/* user info */
.ap-user-info { flex: 1; display: flex; flex-direction: column; gap: 5px; min-width: 0; }
.ap-user-name-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.ap-user-name {
  font-family: var(--font-sans); font-size: 16px; font-weight: 600;
  color: var(--text-head);
}
.ap-you-tag {
  font-family: var(--font-mono); font-size: 11px; letter-spacing: 0.12em;
  text-transform: uppercase; color: var(--accent);
  border: 1px solid rgba(0,212,232,0.3); padding: 2px 6px; border-radius: 2px;
}
.ap-role-badge {
  display: flex; align-items: center; gap: 6px;
  font-family: var(--font-mono); font-size: 12px;
  letter-spacing: 0.1em; text-transform: uppercase;
  padding: 3px 9px; border-radius: 2px; border: 1px solid;
}
.ap-badge-admin   { color: var(--danger);   border-color: rgba(224,60,82,0.3);  background: rgba(224,60,82,0.08); }
.ap-badge-analyst { color: var(--accent);   border-color: rgba(0,212,232,0.3);  background: rgba(0,212,232,0.08); }
.ap-badge-viewer  { color: var(--text-muted); border-color: var(--border-subtle); background: rgba(74,90,122,0.08); }
.ap-dot { width: 6px; height: 6px; border-radius: 50%; flex-shrink: 0; }
.ap-dot-admin   { background: var(--danger); box-shadow: 0 0 5px rgba(224,60,82,0.6); }
.ap-dot-analyst { background: var(--accent); box-shadow: 0 0 5px rgba(0,212,232,0.6); }
.ap-dot-viewer  { background: var(--text-dim); }
.ap-user-email {
  font-family: var(--font-mono); font-size: 12px; color: var(--text-muted);
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.ap-user-joined {
  font-family: var(--font-mono); font-size: 11px; color: var(--text-soft);
}

/* actions */
.ap-user-actions { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
.ap-role-select {
  font-family: var(--font-mono); font-size: 12px; color: var(--text-head);
  background: var(--bg-base); border: 1px solid var(--border-subtle);
  border-radius: 2px; padding: 8px 12px; cursor: pointer;
  transition: border-color 0.15s; min-width: 100px;
}
.ap-role-select:hover:not(:disabled) { border-color: rgba(0,212,232,0.35); }
.ap-role-select:disabled { opacity: 0.3; cursor: not-allowed; }
.ap-delete-btn {
  width: 36px; height: 36px; background: none;
  border: 1px solid var(--border-subtle); border-radius: 2px;
  cursor: pointer; color: var(--text-muted);
  display: flex; align-items: center; justify-content: center;
  transition: color 0.15s, border-color 0.15s, background 0.15s;
  flex-shrink: 0;
}
.ap-delete-btn:hover { color: var(--danger); border-color: rgba(224,60,82,0.3); background: rgba(224,60,82,0.06); }

.ap-empty {
  padding: 40px; text-align: center;
  font-family: var(--font-mono); font-size: 13px; color: var(--text-muted);
  background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 2px;
}

/* ── MODALS ── */
.ap-overlay {
  position: fixed; inset: 0; z-index: 1000;
  background: rgba(8,12,20,0.75); backdrop-filter: blur(2px);
  display: flex; align-items: center; justify-content: center; padding: 24px;
  animation: apFadeBg 0.2s ease both;
}
@keyframes apFadeBg { from { opacity: 0; } to { opacity: 1; } }
.ap-modal {
  position: relative; width: min(100%, 400px);
  background: var(--bg-surface);
  border: 1px solid rgba(224,60,82,0.25); border-radius: 2px;
  padding: 36px 32px 28px;
  animation: apFadeUp 0.25s ease both;
}
.ap-modal-wide { width: min(100%, 480px); }
.ap-modal-warn-icon {
  width: 52px; height: 52px; border-radius: 50%;
  background: rgba(224,60,82,0.08); border: 1px solid rgba(224,60,82,0.25);
  display: flex; align-items: center; justify-content: center;
  margin-bottom: 16px;
}
.ap-modal-title {
  font-family: var(--font-sans); font-size: 20px; font-weight: 700;
  color: var(--text-head); margin: 0 0 10px;
}
.ap-modal-sub {
  font-family: var(--font-mono); font-size: 12px;
  color: var(--text-muted); line-height: 1.7; margin: 0 0 24px;
}
.ap-modal-sub strong { color: var(--text-head); }
.ap-modal-success {
  font-family: var(--font-mono); font-size: 13px; color: var(--accent);
  padding: 20px 0; text-align: center; margin: 0;
}
.ap-modal-actions { display: flex; gap: 10px; margin-top: 6px; }
.ap-modal-cancel {
  flex: 1; padding: 12px;
  font-family: var(--font-mono); font-size: 11px;
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--text-muted); background: none;
  border: 1px solid var(--border-subtle); border-radius: 2px; cursor: pointer;
  transition: color 0.15s, border-color 0.15s;
}
.ap-modal-cancel:hover { color: var(--text-head); border-color: var(--text-soft); }
.ap-modal-confirm {
  flex: 1; padding: 12px;
  font-family: var(--font-mono); font-size: 11px;
  font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase;
  color: #fff; background: var(--danger); border: none;
  border-radius: 2px; cursor: pointer;
  transition: opacity 0.15s, box-shadow 0.15s;
}
.ap-modal-confirm:hover { opacity: 0.9; box-shadow: 0 0 18px rgba(224,60,82,0.3); }
.ap-modal-confirm-accent { background: var(--accent); color: var(--bg-base); }
.ap-modal-confirm-accent:hover { box-shadow: 0 0 18px rgba(0,212,232,0.3); }

/* ── RESPONSIVE ── */
@media (max-width: 640px) {
  .ap-stats-row { grid-template-columns: repeat(2,1fr); }
  .ap-user-card { flex-wrap: wrap; }
  .ap-user-actions { width: 100%; }
}
`;
