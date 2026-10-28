// src/pages/ResetPasswordPage.tsx
import { type ChangeEvent, type FormEvent, useState, useEffect } from "react";
import { useSearchParams, Link, useNavigate } from "react-router-dom";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { BASE_URL } from "../api/apiClient";

export function ResetPasswordPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const token = searchParams.get("token") ?? "";

  const [form, setForm] = useState({ password: "", confirm: "" });
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [success, setSuccess] = useState(false);
  const [tokenMissing, setTokenMissing] = useState(false);

  useEffect(() => {
    if (!token) setTokenMissing(true);
  }, [token]);

  function handleChange(e: ChangeEvent<HTMLInputElement>) {
    setForm((prev) => ({ ...prev, [e.target.name]: e.target.value }));
  }

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError("");

    if (form.password !== form.confirm) {
      setError("Passwords do not match.");
      return;
    }
    if (form.password.length < 6) {
      setError("Password must be at least 6 characters.");
      return;
    }

    setLoading(true);
    try {
      if (IS_MOCK_AUTH) {
        // Mock mode — just simulate success
        await new Promise((r) => setTimeout(r, 800));
      } else {
        const res = await fetch(`${BASE_URL}/auth/reset-password`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token, new_password: form.password }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail ?? data.message ?? "Reset failed");
        }
      }
      setSuccess(true);
      setTimeout(() => navigate("/login"), 2500);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Reset failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <style>{CSS}</style>
      <div className="rsp-root">
        <div className="rsp-grid" />
        <div className="rsp-orb rsp-orb1" />
        <div className="rsp-orb rsp-orb2" />

        <div className="rsp-center">
          <p className="rsp-eyebrow">farhaankhan.dev</p>

          <div className="rsp-card">
            <span className="rsp-cor rsp-ctl" />
            <span className="rsp-cor rsp-ctr" />
            <span className="rsp-cor rsp-cbl" />
            <span className="rsp-cor rsp-cbr" />

            {tokenMissing ? (
              <div className="rsp-state">
                <div className="rsp-state-icon rsp-icon-warn">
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
                    <circle cx="12" cy="12" r="10" />
                    <line x1="12" y1="8" x2="12" y2="12" />
                    <line x1="12" y1="16" x2="12.01" y2="16" />
                  </svg>
                </div>
                <p className="rsp-state-title">Invalid Link</p>
                <p className="rsp-state-sub">
                  This reset link is missing a token. Please request a new one.
                </p>
                <Link to="/forgot-password" className="rsp-action-btn">
                  Request new link →
                </Link>
              </div>
            ) : success ? (
              <div className="rsp-state">
                <div className="rsp-state-icon rsp-icon-ok">
                  <svg
                    width="22"
                    height="22"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="var(--accent)"
                    strokeWidth="2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  >
                    <polyline points="20 6 9 17 4 12" />
                  </svg>
                </div>
                <p className="rsp-state-title">Password Updated</p>
                <p className="rsp-state-sub">Redirecting you to login…</p>
              </div>
            ) : (
              <>
                <div className="rsp-header">
                  <div className="rsp-key-icon">
                    <svg
                      width="16"
                      height="16"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="var(--accent)"
                      strokeWidth="2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      aria-hidden="true"
                    >
                      <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                      <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                    </svg>
                  </div>
                  <div>
                    <p className="rsp-title">Set New Password</p>
                    <p className="rsp-sub">
                      Choose a strong password for your account
                    </p>
                  </div>
                </div>

                <form onSubmit={handleSubmit} noValidate>
                  <div className="rsp-field">
                    <label htmlFor="rsp-password">New Password</label>
                    <input
                      id="rsp-password"
                      name="password"
                      type="password"
                      placeholder="••••••••••••"
                      autoComplete="new-password"
                      required
                      value={form.password}
                      onChange={handleChange}
                    />
                  </div>

                  <div className="rsp-field">
                    <label htmlFor="rsp-confirm">Confirm New Password</label>
                    <input
                      id="rsp-confirm"
                      name="confirm"
                      type="password"
                      placeholder="••••••••••••"
                      autoComplete="new-password"
                      required
                      value={form.confirm}
                      onChange={handleChange}
                    />
                  </div>

                  {error && (
                    <p className="rsp-error" role="alert">
                      ⚠ {error}
                    </p>
                  )}

                  <button className="rsp-btn" type="submit" disabled={loading}>
                    {loading && (
                      <span className="rsp-spinner" aria-hidden="true" />
                    )}
                    {loading ? "Updating…" : "Update password →"}
                  </button>
                </form>

                <div className="rsp-footer">
                  <Link to="/login" className="rsp-link">
                    ← Back to login
                  </Link>
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </>
  );
}

const CSS = `
.rsp-root {
  min-height: 100vh;
  background: var(--bg-base);
  display: flex;
  align-items: center;
  justify-content: center;
  position: relative;
  overflow: hidden;
  padding: 24px;
}

.rsp-grid {
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(rgba(0,212,232,0.03) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,212,232,0.03) 1px, transparent 1px);
  background-size: 40px 40px;
  animation: rspGridMove 20s linear infinite;
  pointer-events: none;
}

@keyframes rspGridMove {
  0% { background-position: 0 0; }
  100% { background-position: 40px 40px; }
}

.rsp-orb {
  position: absolute;
  border-radius: 50%;
  filter: blur(100px);
  pointer-events: none;
}

.rsp-orb1 {
  width: 600px; height: 600px;
  background: var(--accent);
  top: -200px; right: -150px;
  opacity: 0.07;
  animation: rspPulse 9s ease-in-out infinite;
}

.rsp-orb2 {
  width: 500px; height: 500px;
  background: #7c3aed;
  bottom: -200px; left: -150px;
  opacity: 0.07;
  animation: rspPulse 12s ease-in-out infinite reverse;
}

@keyframes rspPulse {
  0%, 100% { transform: scale(1); }
  50% { transform: scale(1.1); }
}

.rsp-center {
  position: relative;
  z-index: 1;
  width: min(100%, 420px);
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 16px;
}

.rsp-eyebrow {
  font-family: var(--font-mono);
  font-size: 12px;
  letter-spacing: 0.22em;
  text-transform: uppercase;
  color: var(--accent);
  opacity: 0.6;
  margin: 0;
}

.rsp-card {
  position: relative;
  width: 100%;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: 2px;
  padding: 36px 32px 28px;
  animation: rspFadeUp 0.4s ease both;
}

@keyframes rspFadeUp {
  from { opacity: 0; transform: translateY(10px); }
  to   { opacity: 1; transform: translateY(0); }
}

.rsp-cor {
  position: absolute;
  width: 10px; height: 10px;
  border-color: rgba(0,212,232,0.3);
  border-style: solid;
}
.rsp-ctl { top: -1px; left: -1px;  border-width: 1px 0 0 1px; }
.rsp-ctr { top: -1px; right: -1px; border-width: 1px 1px 0 0; }
.rsp-cbl { bottom: -1px; left: -1px;  border-width: 0 0 1px 1px; }
.rsp-cbr { bottom: -1px; right: -1px; border-width: 0 1px 1px 0; }

.rsp-header {
  display: flex;
  align-items: center;
  gap: 14px;
  margin-bottom: 26px;
}

.rsp-key-icon {
  width: 44px; height: 44px;
  background: rgba(0,212,232,0.06);
  border: 1px solid rgba(0,212,232,0.15);
  border-radius: 2px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.rsp-title {
  font-family: var(--font-sans);
  font-size: 22px;
  font-weight: 700;
  color: var(--text-head);
  margin: 0 0 2px;
}

.rsp-sub {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  letter-spacing: 0.06em;
  margin: 0;
}

.rsp-field {
  margin-bottom: 18px;
}

.rsp-field label {
  display: block;
  font-family: var(--font-mono);
  font-size: 11px;
  letter-spacing: 0.15em;
  text-transform: uppercase;
  color: var(--text-muted);
  margin-bottom: 8px;
}

.rsp-field input {
  width: 100%;
  background: rgba(0,212,232,0.025);
  border: 1px solid var(--border-subtle);
  border-radius: 2px;
  padding: 14px 15px;
  font-family: var(--font-mono);
  font-size: 14px;
  color: var(--text-head);
  outline: none;
  transition: border-color 0.2s, box-shadow 0.2s, background 0.2s;
  caret-color: var(--accent);
  box-sizing: border-box;
}

.rsp-field input:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(0,212,232,0.06);
  background: rgba(0,212,232,0.04);
}

.rsp-field input::placeholder { color: var(--text-soft); }

.rsp-error {
  font-family: var(--font-mono);
  font-size: 13px;
  color: var(--danger);
  margin: 0 0 14px;
  padding: 9px 11px;
  border: 1px solid rgba(224,60,82,0.2);
  border-radius: 2px;
  background: rgba(224,60,82,0.04);
  letter-spacing: 0.03em;
}

.rsp-btn {
  width: 100%;
  padding: 15px;
  background: var(--accent);
  color: var(--bg-base);
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.15em;
  text-transform: uppercase;
  border: none;
  border-radius: 2px;
  cursor: pointer;
  transition: opacity 0.2s, box-shadow 0.2s;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
}

.rsp-btn:hover:not(:disabled) {
  opacity: 0.9;
  box-shadow: 0 0 28px rgba(0,212,232,0.3);
}

.rsp-btn:disabled { opacity: 0.35; cursor: not-allowed; }

.rsp-spinner {
  display: inline-block;
  width: 11px; height: 11px;
  border: 2px solid rgba(8,12,20,0.25);
  border-top-color: var(--bg-base);
  border-radius: 50%;
  animation: rspSpin 0.65s linear infinite;
}

@keyframes rspSpin { to { transform: rotate(360deg); } }

.rsp-footer {
  margin-top: 18px;
  padding-top: 14px;
  border-top: 1px solid var(--border-subtle);
  text-align: center;
}

.rsp-link {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-muted);
  text-decoration: none;
  letter-spacing: 0.05em;
  transition: color 0.15s;
}

.rsp-link:hover { color: var(--accent); }

/* state screens (success / error) */
.rsp-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
  padding: 20px 0 12px;
  text-align: center;
  animation: rspFadeUp 0.3s ease both;
}

.rsp-state-icon {
  width: 52px; height: 52px;
  border-radius: 50%;
  display: flex; align-items: center; justify-content: center;
  animation: rspPop 0.4s cubic-bezier(0.34,1.56,0.64,1) both;
}

.rsp-icon-ok  { border: 1px solid rgba(0,212,232,0.3);  background: rgba(0,212,232,0.06); }
.rsp-icon-warn { border: 1px solid rgba(224,60,82,0.3); background: rgba(224,60,82,0.06); }

@keyframes rspPop {
  from { transform: scale(0.5); opacity: 0; }
  to   { transform: scale(1); opacity: 1; }
}

.rsp-state-title {
  font-family: var(--font-sans);
  font-size: 20px;
  font-weight: 700;
  color: var(--text-head);
  margin: 0;
}

.rsp-state-sub {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-muted);
  line-height: 1.6;
  margin: 0;
  max-width: 280px;
}

.rsp-action-btn {
  margin-top: 6px;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--accent);
  text-decoration: none;
  letter-spacing: 0.05em;
  transition: opacity 0.15s;
}

.rsp-action-btn:hover { opacity: 0.8; }
`;
