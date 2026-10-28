// src/pages/RegisterPage.tsx
import { type ChangeEvent, type FormEvent, useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { apiRegister } from "../api/auth";
import { mockRegister, IS_MOCK_AUTH } from "../api/mockAuth";

interface RegisterForm {
  name: string;
  email: string;
  password: string;
  confirmPassword: string;
}

export function RegisterPage() {
  const navigate = useNavigate();

  const [form, setForm] = useState<RegisterForm>({
    name: "",
    email: "",
    password: "",
    confirmPassword: "",
  });
  const [error, setError] = useState<string>("");
  const [success, setSuccess] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);

  function handleChange(e: ChangeEvent<HTMLInputElement>) {
    setForm((prev) => ({ ...prev, [e.target.name]: e.target.value }));
  }

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError("");

    if (form.password !== form.confirmPassword) {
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
        await mockRegister(form.name, form.email, form.password);
      } else {
        await apiRegister({
          username: form.name,
          email: form.email,
          password: form.password,
        });
      }
      setSuccess(true);
      setTimeout(() => navigate("/login"), 1800);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <style>{CSS}</style>
      <div className="rp-root">
        {/* ── LEFT PANEL ── */}
        <div className="rp-left">
          <div className="rp-grid" />
          <div className="rp-orb rp-orb1" />
          <div className="rp-orb rp-orb2" />
          <div className="rp-scanline" />

          <div className="rp-left-content">
            <p className="rp-eyebrow">Aegis Security</p>

            <h1 className="rp-brand">
              Join the
              <br />
              <span>Defense</span>
              <br />
              Network
            </h1>

            <p className="rp-tagline">
              Create your operator account and gain
              <br />
              access to the AI-powered security platform.
            </p>

            <div className="rp-checklist">
              <div className="rp-check">
                <span className="rp-check-icon">✓</span>
                <span>Real-time threat detection &amp; alerting</span>
              </div>
              <div className="rp-check">
                <span className="rp-check-icon">✓</span>
                <span>HITL queue &amp; autonomous response</span>
              </div>
              <div className="rp-check">
                <span className="rp-check-icon">✓</span>
                <span>Forensic analysis &amp; incident export</span>
              </div>
              <div className="rp-check">
                <span className="rp-check-icon">✓</span>
                <span>AI signature generation &amp; RL agent</span>
              </div>
            </div>

            <div className="rp-badges">
              <span className="rp-badge">Suricata IDS</span>
              <span className="rp-badge">Wazuh SIEM</span>
              <span className="rp-badge">XGBoost ML</span>
              <span className="rp-badge">MITRE ATT&amp;CK</span>
              <span className="rp-badge">HITL Queue</span>
              <span className="rp-badge">RL Agent</span>
            </div>
          </div>
        </div>

        {/* ── RIGHT PANEL ── */}
        <div className="rp-right">
          <div className="rp-form-wrap">
            <div className={`rp-card ${success ? "rp-card-success" : ""}`}>
              <span className="rp-cor rp-ctl" />
              <span className="rp-cor rp-ctr" />
              <span className="rp-cor rp-cbl" />
              <span className="rp-cor rp-cbr" />

              {success ? (
                <div className="rp-success-state">
                  <div className="rp-success-icon">
                    <svg
                      width="28"
                      height="28"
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
                  <p className="rp-success-title">Account Created</p>
                  <p className="rp-success-sub">Redirecting to login…</p>
                </div>
              ) : (
                <>
                  <div className="rp-card-header">
                    <div className="rp-shield-icon">
                      <svg
                        width="18"
                        height="18"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="var(--accent)"
                        strokeWidth="2"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        aria-hidden="true"
                      >
                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                      </svg>
                    </div>
                    <div>
                      <p className="rp-card-title">Create Account</p>
                      <p className="rp-card-sub">New operator registration</p>
                    </div>
                  </div>

                  <form onSubmit={handleSubmit} noValidate>
                    <div className="rp-field">
                      <label htmlFor="name">Username</label>
                      <input
                        id="name"
                        name="name"
                        type="text"
                        placeholder="operator_handle"
                        autoComplete="username"
                        required
                        value={form.name}
                        onChange={handleChange}
                      />
                    </div>

                    <div className="rp-field">
                      <label htmlFor="email">Email Address</label>
                      <input
                        id="email"
                        name="email"
                        type="email"
                        placeholder="operator@domain.com"
                        autoComplete="email"
                        required
                        value={form.email}
                        onChange={handleChange}
                      />
                    </div>

                    <div className="rp-field-row">
                      <div className="rp-field">
                        <label htmlFor="password">Password</label>
                        <input
                          id="password"
                          name="password"
                          type="password"
                          placeholder="••••••••••••"
                          autoComplete="new-password"
                          required
                          value={form.password}
                          onChange={handleChange}
                        />
                      </div>

                      <div className="rp-field">
                        <label htmlFor="confirmPassword">
                          Confirm Password
                        </label>
                        <input
                          id="confirmPassword"
                          name="confirmPassword"
                          type="password"
                          placeholder="••••••••••••"
                          autoComplete="new-password"
                          required
                          value={form.confirmPassword}
                          onChange={handleChange}
                        />
                      </div>
                    </div>

                    {error && (
                      <p className="rp-error" role="alert">
                        ⚠ {error}
                      </p>
                    )}

                    <button className="rp-btn" type="submit" disabled={loading}>
                      {loading && (
                        <span className="rp-spinner" aria-hidden="true" />
                      )}
                      {loading ? "Creating account…" : "Create account →"}
                    </button>
                  </form>

                  <div className="rp-card-footer">
                    <span className="rp-footer-text">
                      Already have an account?
                    </span>
                    <Link to="/login" className="rp-footer-link">
                      Sign in →
                    </Link>
                    {IS_MOCK_AUTH && (
                      <span className="rp-pill rp-pill-mock">⚠ MOCK MODE</span>
                    )}
                  </div>
                </>
              )}
            </div>

            <div className="rp-note">
              <span className="rp-pill">viewer</span>
              <span className="rp-note-text">
                New accounts are created with Viewer role. An admin can elevate
                your access.
              </span>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}

const CSS = `
.rp-root {
  display: flex;
  min-height: 100vh;
  background: var(--bg-base);
  overflow: hidden;
}

/* ── LEFT ── */
.rp-left {
  flex: 0.92;
  position: relative;
  display: flex;
  align-items: center;
  justify-content: flex-start;
  padding: clamp(28px, 2.5vw, 44px) clamp(44px, 5.5vw, 76px);
  overflow: hidden;
  border-right: 1px solid var(--border-subtle);
}

.rp-grid {
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(rgba(0,212,232,0.03) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,212,232,0.03) 1px, transparent 1px);
  background-size: 40px 40px;
  animation: rpGridMove 20s linear infinite;
  pointer-events: none;
}

@keyframes rpGridMove {
  0% { background-position: 0 0; }
  100% { background-position: 40px 40px; }
}

.rp-orb {
  position: absolute;
  border-radius: 50%;
  filter: blur(90px);
  pointer-events: none;
}

.rp-orb1 {
  width: 500px;
  height: 500px;
  background: var(--accent);
  top: -160px;
  right: -100px;
  opacity: 0.12;
  animation: rpPulse 8s ease-in-out infinite;
}

.rp-orb2 {
  width: 420px;
  height: 420px;
  background: #7c3aed;
  bottom: -120px;
  left: -80px;
  opacity: 0.1;
  animation: rpPulse 11s ease-in-out infinite reverse;
}

@keyframes rpPulse {
  0%, 100% { transform: scale(1); opacity: 0.12; }
  50% { transform: scale(1.15); opacity: 0.2; }
}

.rp-scanline {
  position: absolute;
  left: 0;
  right: 0;
  height: 2px;
  background: linear-gradient(90deg, transparent, rgba(0,212,232,0.15), transparent);
  animation: rpScan 6s ease-in-out infinite;
  pointer-events: none;
}

@keyframes rpScan {
  0%   { top: 0%;   opacity: 0; }
  10%  { opacity: 1; }
  90%  { opacity: 1; }
  100% { top: 100%; opacity: 0; }
}

.rp-left-content {
  position: relative;
  z-index: 1;
  width: min(100%, 520px);
}

.rp-eyebrow {
  font-family: var(--font-mono);
  font-size: clamp(9px, 0.7vw, 11px);
  letter-spacing: 0.22em;
  text-transform: uppercase;
  color: var(--accent);
  margin: 0 0 clamp(14px, 1.4vw, 22px);
  opacity: 0.7;
}

.rp-brand {
  font-family: var(--font-sans);
  font-size: clamp(42px, 4.2vw, 68px);
  font-weight: 700;
  line-height: 0.92;
  color: var(--text-head);
  margin: 0 0 clamp(16px, 1.6vw, 26px);
  letter-spacing: -0.02em;
}

.rp-brand span {
  color: var(--accent);
}

.rp-tagline {
  font-family: 'Inter', sans-serif;
  font-size: clamp(13px, 1vw, 16px);
  color: var(--text-muted);
  line-height: 1.6;
  margin: 0 0 clamp(22px, 2.2vw, 32px);
}

.rp-checklist {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-bottom: clamp(18px, 1.6vw, 26px);
}

.rp-check {
  display: flex;
  align-items: center;
  gap: 10px;
  font-family: var(--font-mono);
  font-size: clamp(11px, 0.82vw, 13px);
  color: var(--text-muted);
}

.rp-check-icon {
  color: var(--accent);
  font-size: 12px;
  flex-shrink: 0;
}

.rp-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.rp-badge {
  font-family: var(--font-mono);
  font-size: clamp(8px, 0.62vw, 10px);
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: var(--text-muted);
  padding: 4px 10px;
  border: 1px solid var(--border-subtle);
  border-radius: 2px;
  background: rgba(14,18,32,0.4);
}

/* ── RIGHT ── */
.rp-right {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: clamp(28px, 2.5vw, 44px) clamp(32px, 3.5vw, 56px);
  background: var(--bg-base);
}

.rp-form-wrap {
  width: min(100%, 500px);
  display: flex;
  flex-direction: column;
  gap: clamp(12px, 1.2vw, 18px);
}

.rp-card {
  position: relative;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: 2px;
  padding: clamp(28px, 2.2vw, 38px) clamp(26px, 2vw, 36px) clamp(22px, 1.8vw, 30px);
  animation: rpFadeUp 0.4s ease both;
  transition: border-color 0.3s;
}

.rp-card-success {
  border-color: rgba(0,212,232,0.3);
}

@keyframes rpFadeUp {
  from { opacity: 0; transform: translateY(10px); }
  to   { opacity: 1; transform: translateY(0); }
}

/* corner accents */
.rp-cor {
  position: absolute;
  width: 10px;
  height: 10px;
  border-color: rgba(0,212,232,0.3);
  border-style: solid;
}
.rp-ctl { top: -1px; left: -1px;  border-width: 1px 0 0 1px; }
.rp-ctr { top: -1px; right: -1px; border-width: 1px 1px 0 0; }
.rp-cbl { bottom: -1px; left: -1px;  border-width: 0 0 1px 1px; }
.rp-cbr { bottom: -1px; right: -1px; border-width: 0 1px 1px 0; }

/* success state */
.rp-success-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 52px 0;
  gap: 12px;
  animation: rpFadeUp 0.3s ease both;
}

.rp-success-icon {
  width: 56px;
  height: 56px;
  border: 1px solid rgba(0,212,232,0.3);
  border-radius: 50%;
  background: rgba(0,212,232,0.06);
  display: flex;
  align-items: center;
  justify-content: center;
  margin-bottom: 6px;
  animation: rpSuccessPop 0.4s cubic-bezier(0.34,1.56,0.64,1) both;
}

@keyframes rpSuccessPop {
  from { transform: scale(0.5); opacity: 0; }
  to   { transform: scale(1);   opacity: 1; }
}

.rp-success-title {
  font-family: var(--font-sans);
  font-size: 22px;
  font-weight: 700;
  color: var(--text-head);
  margin: 0;
}

.rp-success-sub {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-muted);
  letter-spacing: 0.08em;
  margin: 0;
}

.rp-card-header {
  display: flex;
  align-items: center;
  gap: clamp(12px, 1vw, 16px);
  margin-bottom: clamp(22px, 1.8vw, 28px);
}

.rp-shield-icon {
  width: clamp(42px, 2.8vw, 52px);
  height: clamp(42px, 2.8vw, 52px);
  background: rgba(0,212,232,0.06);
  border: 1px solid rgba(0,212,232,0.15);
  border-radius: 2px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.rp-card-title {
  font-family: var(--font-sans);
  font-size: clamp(20px, 1.45vw, 24px);
  font-weight: 700;
  color: var(--text-head);
  margin: 0 0 2px;
}

.rp-card-sub {
  font-family: var(--font-mono);
  font-size: clamp(10px, 0.72vw, 11px);
  color: var(--text-muted);
  letter-spacing: 0.06em;
  margin: 0;
}

.rp-field {
  margin-bottom: clamp(14px, 1.1vw, 18px);
  flex: 1;
}

.rp-field-row {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 14px;
}

.rp-field label {
  display: block;
  font-family: var(--font-mono);
  font-size: clamp(10px, 0.7vw, 11px);
  letter-spacing: 0.15em;
  text-transform: uppercase;
  color: var(--text-muted);
  margin-bottom: 8px;
}

.rp-field input {
  width: 100%;
  background: rgba(0,212,232,0.025);
  border: 1px solid var(--border-subtle);
  border-radius: 2px;
  padding: clamp(12px, 1vw, 15px) 15px;
  font-family: var(--font-mono);
  font-size: clamp(13px, 0.95vw, 14px);
  color: var(--text-head);
  outline: none;
  transition: border-color 0.2s, box-shadow 0.2s, background 0.2s;
  caret-color: var(--accent);
  box-sizing: border-box;
}

.rp-field input:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(0,212,232,0.06);
  background: rgba(0,212,232,0.04);
}

.rp-field input::placeholder { color: var(--text-soft); }

.rp-error {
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

.rp-btn {
  width: 100%;
  padding: clamp(13px, 1.1vw, 16px);
  margin-top: 4px;
  background: var(--accent);
  color: var(--bg-base);
  font-family: var(--font-mono);
  font-size: clamp(11px, 0.85vw, 13px);
  font-weight: 700;
  letter-spacing: 0.15em;
  text-transform: uppercase;
  border: none;
  border-radius: 2px;
  cursor: pointer;
  transition: opacity 0.2s, transform 0.1s, box-shadow 0.2s;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
}

.rp-btn:hover:not(:disabled) {
  opacity: 0.9;
  box-shadow: 0 0 28px rgba(0,212,232,0.3);
}

.rp-btn:active:not(:disabled) { transform: scale(0.99); }
.rp-btn:disabled { opacity: 0.35; cursor: not-allowed; }

.rp-spinner {
  display: inline-block;
  width: 11px;
  height: 11px;
  border: 2px solid rgba(8,12,20,0.25);
  border-top-color: var(--bg-base);
  border-radius: 50%;
  animation: rpSpin 0.65s linear infinite;
  flex-shrink: 0;
}

@keyframes rpSpin { to { transform: rotate(360deg); } }

.rp-card-footer {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--border-subtle);
}

.rp-footer-text {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-muted);
  letter-spacing: 0.04em;
}

.rp-footer-link {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--accent);
  text-decoration: none;
  letter-spacing: 0.04em;
  transition: opacity 0.15s;
}

.rp-footer-link:hover { opacity: 0.8; }

.rp-pill {
  font-family: var(--font-mono);
  font-size: 11px;
  letter-spacing: 0.08em;
  color: var(--text-muted);
  padding: 3px 8px;
  border: 1px solid var(--border-subtle);
  border-radius: 2px;
  text-transform: uppercase;
}

.rp-pill-mock {
  color: var(--warn);
  border-color: rgba(212,134,10,0.3);
  background: rgba(212,134,10,0.05);
}

.rp-note {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 14px 16px;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: 2px;
  animation: rpFadeUp 0.55s ease both;
}

.rp-note-text {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  letter-spacing: 0.03em;
  line-height: 1.5;
}

/* Responsive */
@media (max-width: 1280px) {
  .rp-left { flex: 0.88; }
  .rp-right { flex: 1.12; }
  .rp-brand { font-size: clamp(26px, 2.2vw, 38px); }
}

@media (max-width: 1024px) {
  .rp-root { flex-direction: column; }
  .rp-left { flex: none; min-height: 44vh; border-right: none; border-bottom: 1px solid var(--border-subtle); padding: 32px 24px; }
  .rp-right { flex: none; padding: 28px 22px 34px; }
  .rp-left-content { width: 100%; max-width: 100%; }
  .rp-brand { font-size: clamp(28px, 7vw, 38px); }
  .rp-form-wrap { width: min(100%, 560px); }
}

@media (max-width: 640px) {
  .rp-field-row { grid-template-columns: 1fr; gap: 0; }
}

@media (max-width: 480px) {
  .rp-left { padding: 24px 16px; min-height: 36vh; }
  .rp-right { padding: 22px 14px 28px; }
  .rp-brand { font-size: clamp(36px, 11vw, 52px); line-height: 0.95; }
  .rp-card { padding: 26px 18px 22px; }
}
`;
