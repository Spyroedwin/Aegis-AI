// src/pages/LoginPage.tsx
import { type ChangeEvent, type FormEvent, useState } from "react";
import { useNavigate, useLocation, Link } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import type { LoginRequest } from "../types/auth";
import { apiLogin } from "../api/auth";
import { mockLogin, IS_MOCK_AUTH } from "../api/mockAuth";

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: Location })?.from?.pathname ?? "/";

  const [form, setForm] = useState<LoginRequest>({
    username: "",
    password: "",
  });
  const [error, setError] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);

  function handleChange(e: ChangeEvent<HTMLInputElement>) {
    setForm((prev) => ({ ...prev, [e.target.name]: e.target.value }));
  }

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const data = IS_MOCK_AUTH
        ? await mockLogin(form.username, form.password)
        : await apiLogin(form);
      login(data.token, data.user);
      navigate(from, { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <style>{CSS}</style>

      <div className="lp-root">
        {/* ── Background effects ── */}
        <div className="lp-grid-bg" />
        <div className="lp-orb lp-orb1" />
        <div className="lp-orb lp-orb2" />

        {/* ── Main layout ── */}
        <div className="lp-layout">
          {/* ── LEFT: branding ── */}
          <div className="lp-brand-col">
            <div className="lp-brand-inner">
              {/* eyebrow */}
              <p className="lp-eyebrow">
                <span className="lp-eyebrow-dot" />
                Aegis Security
              </p>

              {/* word mark */}
              <div className="lp-wordmark">
                <span className="lp-wordmark-main">AEGIS</span>
                <span className="lp-wordmark-dash">—</span>
                <span className="lp-wordmark-ai">AI</span>
              </div>

              <h1 className="lp-headline">
                Autonomous
                <br />
                Cyber
                <br />
                <span>Defense.</span>
              </h1>

              <p className="lp-tagline">
                Self-learning threat detection, autonomous response, and
                human-in-the-loop oversight — production-ready.
              </p>

              {/* stats row */}
              <div className="lp-stats">
                {[
                  { val: "87.4%", label: "Detection accuracy" },
                  { val: "<80ms", label: "Response latency" },
                  { val: "24 / 7", label: "Autonomous watch" },
                ].map(({ val, label }) => (
                  <div key={label} className="lp-stat">
                    <span className="lp-stat-val">{val}</span>
                    <span className="lp-stat-label">{label}</span>
                  </div>
                ))}
              </div>

              {/* tech badges */}
              <div className="lp-tech-row">
                {[
                  "Suricata IDS",
                  "Wazuh SIEM",
                  "XGBoost",
                  "MITRE ATT&CK",
                  "Cuckoo",
                  "RL Agent",
                ].map((t) => (
                  <span key={t} className="lp-tech-badge">
                    {t}
                  </span>
                ))}
              </div>
            </div>
          </div>

          {/* ── RIGHT: auth form ── */}
          <div className="lp-auth-col">
            <div className="lp-auth-inner">
              {/* form card */}
              <div className="lp-card">
                {/* corner marks */}
                <span className="lp-corner lp-corner-tl" />
                <span className="lp-corner lp-corner-tr" />
                <span className="lp-corner lp-corner-bl" />
                <span className="lp-corner lp-corner-br" />

                <div className="lp-card-head">
                  <div className="lp-shield-icon">
                    <svg
                      width="19"
                      height="19"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="var(--accent)"
                      strokeWidth="2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    >
                      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                    </svg>
                  </div>
                  <div>
                    <p className="lp-card-title">Operator Access</p>
                    <p className="lp-card-sub">Authenticate to continue</p>
                  </div>
                </div>

                <form onSubmit={handleSubmit} noValidate>
                  <div className="lp-field">
                    <label htmlFor="username">Username</label>
                    <input
                      id="username"
                      name="username"
                      type="text"
                      placeholder="operator_id"
                      autoComplete="username"
                      required
                      value={form.username}
                      onChange={handleChange}
                    />
                  </div>

                  <div className="lp-field">
                    <label htmlFor="password">Password</label>
                    <input
                      id="password"
                      name="password"
                      type="password"
                      placeholder="••••••••••••"
                      autoComplete="current-password"
                      required
                      value={form.password}
                      onChange={handleChange}
                    />
                    <div className="lp-forgot-row">
                      <Link to="/forgot-password" className="lp-forgot-link">
                        Forgot password?
                      </Link>
                    </div>
                  </div>

                  {error && (
                    <p className="lp-error" role="alert">
                      <svg
                        width="12"
                        height="12"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2.5"
                      >
                        <circle cx="12" cy="12" r="10" />
                        <line x1="12" y1="8" x2="12" y2="12" />
                        <line x1="12" y1="16" x2="12.01" y2="16" />
                      </svg>
                      {error}
                    </p>
                  )}

                  <button className="lp-btn" type="submit" disabled={loading}>
                    {loading && (
                      <span className="lp-spinner" aria-hidden="true" />
                    )}
                    <span>{loading ? "Authenticating…" : "Authenticate"}</span>
                    {!loading && (
                      <svg
                        width="14"
                        height="14"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2.5"
                      >
                        <path d="M5 12h14M12 5l7 7-7 7" />
                      </svg>
                    )}
                  </button>
                </form>

                <div className="lp-card-footer">
                  <span className="lp-pill">JWT · 8hr</span>
                  <span className="lp-pill">RBAC</span>
                  <span className="lp-pill">TLS</span>
                  {IS_MOCK_AUTH && (
                    <span className="lp-pill lp-pill-warn">⚠ MOCK</span>
                  )}
                  <Link to="/register" className="lp-register-link">
                    Register →
                  </Link>
                </div>
              </div>

              {/* Mock credentials (only in mock mode) */}
              {IS_MOCK_AUTH && (
                <div className="lp-mock-box">
                  <p className="lp-mock-title">Mock credentials</p>
                  <div className="lp-mock-rows">
                    {[
                      {
                        role: "admin",
                        cred: "admin / admin",
                        desc: "Full control",
                        cls: "lp-role-admin",
                      },
                      {
                        role: "analyst",
                        cred: "analyst / analyst",
                        desc: "HITL + exports",
                        cls: "lp-role-analyst",
                      },
                      {
                        role: "viewer",
                        cred: "viewer / viewer",
                        desc: "Read only",
                        cls: "lp-role-viewer",
                      },
                    ].map(({ role, cred, desc, cls }) => (
                      <div key={role} className="lp-mock-row">
                        <span className={`lp-role-tag ${cls}`}>{role}</span>
                        <span className="lp-mock-cred">{cred}</span>
                        <span className="lp-mock-desc">{desc}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Access levels */}
              <div className="lp-access-levels">
                <p className="lp-access-title">Access levels</p>
                <div className="lp-access-grid">
                  {[
                    {
                      role: "admin",
                      desc: "Full control",
                      cls: "lp-role-admin",
                    },
                    {
                      role: "analyst",
                      desc: "HITL + exports",
                      cls: "lp-role-analyst",
                    },
                    {
                      role: "viewer",
                      desc: "Read only",
                      cls: "lp-role-viewer",
                    },
                  ].map(({ role, desc, cls }) => (
                    <div key={role} className={`lp-access-card ${cls}-card`}>
                      <span className={`lp-access-dot ${cls}-dot`} />
                      <span className="lp-access-role">{role}</span>
                      <span className="lp-access-desc">{desc}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}

const CSS = `
/* ─────────────────────────────────────────────
   LoginPage v2 — "Hardened Ops"
   
   Left: full-bleed brand statement, asymmetric layout
   Right: clean auth card with intentional depth
   ───────────────────────────────────────────── */

.lp-root {
  min-height: 100vh;
  background: var(--bg-base);
  position: relative;
  overflow: hidden;
  display: flex;
  align-items: stretch;
}

/* ── Background ── */
.lp-grid-bg {
  position: fixed; inset: 0;
  background-image:
    linear-gradient(rgba(0,200,224,0.025) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,200,224,0.025) 1px, transparent 1px);
  background-size: 48px 48px;
  pointer-events: none;
}

.lp-orb {
  position: fixed;
  border-radius: 50%;
  filter: blur(120px);
  pointer-events: none;
}
.lp-orb1 {
  width: 600px; height: 600px;
  background: radial-gradient(ellipse, rgba(0,200,224,0.1), transparent 70%);
  top: -200px; right: -100px;
}
.lp-orb2 {
  width: 500px; height: 500px;
  background: radial-gradient(ellipse, rgba(214,56,80,0.07), transparent 70%);
  bottom: -150px; left: -100px;
}

/* ── Layout ── */
.lp-layout {
  position: relative; z-index: 1;
  width: 100%; display: flex; min-height: 100vh;
}

/* ── Brand column ── */
.lp-brand-col {
  flex: 1.1;
  display: flex; align-items: center;
  padding: clamp(32px, 4vw, 64px) clamp(32px, 5vw, 80px);
  border-right: 1px solid var(--border-subtle);
  position: relative;
}

.lp-brand-inner {
  width: min(100%, 540px);
  display: flex; flex-direction: column; gap: 0;
}

.lp-eyebrow {
  display: flex; align-items: center; gap: 8px;
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.18em; text-transform: uppercase;
  color: var(--text-muted);
  margin-bottom: 24px;
}
.lp-eyebrow-dot {
  width: 5px; height: 5px; border-radius: 50%;
  background: var(--accent);
  box-shadow: 0 0 8px var(--accent-glow);
  animation: lpBlink 2.5s ease-in-out infinite; flex-shrink: 0;
}
@keyframes lpBlink { 0%,100%{opacity:1} 50%{opacity:0.3} }

.lp-wordmark {
  display: flex; align-items: baseline; gap: 10px;
  margin-bottom: 18px;
}
.lp-wordmark-main {
  font-family: var(--font-display); font-size: var(--text-xl);
  font-weight: 800; letter-spacing: 0.16em;
  color: var(--accent-text);
}
.lp-wordmark-dash {
  font-family: var(--font-mono); font-size: var(--text-lg);
  color: var(--text-soft);
}
.lp-wordmark-ai {
  font-family: var(--font-mono); font-size: var(--text-md);
  letter-spacing: 0.12em; color: var(--text-muted);
}

.lp-headline {
  font-family: var(--font-display);
  font-size: clamp(40px, 4.8vw, 72px);
  font-weight: 800;
  line-height: 0.9;
  color: var(--text-head);
  letter-spacing: -0.02em;
  margin-bottom: 28px;
}
.lp-headline span { color: var(--accent-text); }

.lp-tagline {
  font-family: var(--font-mono); font-size: var(--text-sm);
  line-height: 1.7; color: var(--text-muted);
  margin-bottom: 36px;
  max-width: 420px;
  letter-spacing: 0.01em;
}

/* Stats */
.lp-stats {
  display: flex; gap: 0;
  border: 1px solid var(--border-subtle);
  border-radius: var(--r-md);
  background: var(--bg-surface);
  overflow: hidden;
  margin-bottom: 24px;
  box-shadow: var(--shadow-sm);
}
.lp-stat {
  flex: 1; display: flex; flex-direction: column; gap: 4px;
  padding: 18px 20px;
  border-right: 1px solid var(--border-subtle);
}
.lp-stat:last-child { border-right: none; }
.lp-stat-val {
  font-family: var(--font-display); font-size: var(--text-xl);
  font-weight: 700; color: var(--accent-text); line-height: 1;
}
.lp-stat-label {
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.08em; color: var(--text-muted);
}

/* Tech badges */
.lp-tech-row {
  display: flex; flex-wrap: wrap; gap: 6px;
}
.lp-tech-badge {
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.06em;
  color: var(--text-muted);
  padding: 4px 10px;
  border: 1px solid var(--border-subtle);
  border-radius: var(--r-sm);
  background: rgba(0,0,0,0.2);
  transition: border-color 0.15s, color 0.15s;
}
.lp-tech-badge:hover {
  border-color: var(--accent-border);
  color: var(--accent-text);
}

/* ── Auth column ── */
.lp-auth-col {
  flex: 0.9;
  display: flex; align-items: center; justify-content: center;
  padding: clamp(32px, 4vw, 60px) clamp(28px, 4vw, 56px);
  background: var(--bg-surface);
}

.lp-auth-inner {
  width: min(100%, 440px);
  display: flex; flex-direction: column; gap: 14px;
}

/* ── Card ── */
.lp-card {
  position: relative;
  background: var(--bg-raised);
  border: 1px solid var(--border-mid);
  border-radius: var(--r-lg);
  padding: clamp(24px, 2.5vw, 36px);
  box-shadow: var(--shadow-md);
  animation: lpFadeUp 0.4s ease both;
}
@keyframes lpFadeUp {
  from { opacity: 0; transform: translateY(12px); }
  to   { opacity: 1; transform: translateY(0); }
}

/* Corner marks */
.lp-corner {
  position: absolute;
  width: 12px; height: 12px;
  border-color: var(--accent-border);
  border-style: solid;
}
.lp-corner-tl { top: -1px; left: -1px;  border-width: 1.5px 0 0 1.5px; }
.lp-corner-tr { top: -1px; right: -1px; border-width: 1.5px 1.5px 0 0; }
.lp-corner-bl { bottom: -1px; left: -1px;  border-width: 0 0 1.5px 1.5px; }
.lp-corner-br { bottom: -1px; right: -1px; border-width: 0 1.5px 1.5px 0; }

.lp-card-head {
  display: flex; align-items: center; gap: 14px;
  margin-bottom: 26px;
}
.lp-shield-icon {
  width: 46px; height: 46px; flex-shrink: 0;
  background: var(--accent-dim); border: 1px solid var(--accent-border);
  border-radius: var(--r-md);
  display: flex; align-items: center; justify-content: center;
  box-shadow: var(--shadow-accent);
}
.lp-card-title {
  font-family: var(--font-display); font-size: var(--text-lg);
  font-weight: 700; color: var(--text-bright); margin: 0 0 2px;
  letter-spacing: -0.01em;
}
.lp-card-sub {
  font-family: var(--font-mono); font-size: var(--text-xs);
  color: var(--text-muted); letter-spacing: 0.05em; margin: 0;
}

/* ── Fields ── */
.lp-field { margin-bottom: 18px; }
.lp-field label {
  display: block;
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.14em; text-transform: uppercase;
  color: var(--text-muted); margin-bottom: 7px;
}
.lp-field input {
  width: 100%;
  background: var(--bg-overlay);
  border: 1px solid var(--border-mid);
  border-radius: var(--r-md);
  padding: 13px 14px;
  font-family: var(--font-mono); font-size: var(--text-sm);
  color: var(--text-bright);
  outline: none;
  transition: border-color 0.18s, box-shadow 0.18s, background 0.18s;
  caret-color: var(--accent);
}
.lp-field input:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(0,200,224,0.08);
  background: rgba(0,200,224,0.03);
}
.lp-field input::placeholder { color: var(--text-muted); }

.lp-forgot-row { display: flex; justify-content: flex-end; margin-top: 6px; }
.lp-forgot-link {
  font-family: var(--font-mono); font-size: var(--text-xs);
  color: var(--text-muted); transition: color 0.15s;
  letter-spacing: 0.03em;
}
.lp-forgot-link:hover { color: var(--accent-text); }

/* ── Error ── */
.lp-error {
  display: flex; align-items: center; gap: 8px;
  font-family: var(--font-mono); font-size: var(--text-xs);
  color: var(--danger-bright);
  margin: 0 0 16px;
  padding: 9px 12px;
  border: 1px solid var(--danger-border);
  border-radius: var(--r-md);
  background: var(--danger-dim);
  letter-spacing: 0.02em;
}

/* ── Button ── */
.lp-btn {
  width: 100%; margin-top: 4px;
  padding: 14px 20px;
  background: var(--accent);
  color: var(--bg-base);
  font-family: var(--font-display); font-size: var(--text-sm);
  font-weight: 700; letter-spacing: 0.06em;
  border: none; border-radius: var(--r-md);
  cursor: pointer;
  display: flex; align-items: center; justify-content: center; gap: 8px;
  transition: opacity 0.2s, box-shadow 0.2s, transform 0.1s;
}
.lp-btn:hover:not(:disabled) {
  opacity: 0.92;
  box-shadow: var(--shadow-accent), 0 4px 16px rgba(0,200,224,0.25);
}
.lp-btn:active:not(:disabled) { transform: scale(0.99); }
.lp-btn:disabled { opacity: 0.35; cursor: not-allowed; }

.lp-spinner {
  display: inline-block; width: 12px; height: 12px;
  border: 2px solid rgba(6,11,18,0.25); border-top-color: var(--bg-base);
  border-radius: 50%; animation: lpSpin 0.65s linear infinite; flex-shrink: 0;
}
@keyframes lpSpin { to { transform: rotate(360deg); } }

/* ── Card footer ── */
.lp-card-footer {
  display: flex; flex-wrap: wrap; align-items: center; gap: 6px;
  margin-top: 18px; padding-top: 16px;
  border-top: 1px solid var(--border-subtle);
}
.lp-pill {
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.08em; color: var(--text-muted);
  padding: 2px 7px; border: 1px solid var(--border-subtle);
  border-radius: var(--r-sm); text-transform: uppercase;
}
.lp-pill-warn {
  color: var(--warn-bright); border-color: var(--warn-border); background: var(--warn-dim);
}
.lp-register-link {
  margin-left: auto;
  font-family: var(--font-mono); font-size: var(--text-xs);
  color: var(--accent-text); transition: opacity 0.15s;
  letter-spacing: 0.04em;
}
.lp-register-link:hover { opacity: 0.75; }

/* ── Mock hint ── */
.lp-mock-box {
  background: var(--warn-dim); border: 1px solid var(--warn-border);
  border-radius: var(--r-md); padding: 14px 16px;
  animation: lpFadeUp 0.5s ease both;
}
.lp-mock-title {
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--warn-bright); margin: 0 0 10px; opacity: 0.9;
}
.lp-mock-rows { display: flex; flex-direction: column; gap: 6px; }
.lp-mock-row {
  display: flex; align-items: center; gap: 10px;
  font-family: var(--font-mono); font-size: var(--text-xs);
}
.lp-role-tag {
  font-size: var(--text-xs); font-weight: 500;
  letter-spacing: 0.1em; text-transform: uppercase;
  padding: 2px 7px; border-radius: var(--r-sm); border: 1px solid;
  min-width: 60px; text-align: center;
}
.lp-role-admin   { color: var(--danger-bright); border-color: var(--danger-border); background: var(--danger-dim); }
.lp-role-analyst { color: var(--accent-text);   border-color: var(--accent-border); background: var(--accent-dim); }
.lp-role-viewer  { color: var(--text-muted);    border-color: var(--border-subtle); background: transparent; }
.lp-mock-cred { color: var(--text-head); }
.lp-mock-desc { color: var(--text-muted); margin-left: auto; }

/* ── Access levels ── */
.lp-access-levels {
  background: var(--bg-raised); border: 1px solid var(--border-subtle);
  border-radius: var(--r-md); padding: 16px 18px;
  animation: lpFadeUp 0.55s ease both;
}
.lp-access-title {
  font-family: var(--font-mono); font-size: var(--text-xs);
  letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--text-muted); margin: 0 0 12px;
}
.lp-access-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }

.lp-access-card {
  display: flex; flex-direction: column; gap: 4px;
  padding: 10px 10px 8px;
  border: 1px solid var(--border-subtle); border-radius: var(--r-md);
  background: var(--bg-overlay);
}
.lp-role-admin-card   { border-color: var(--danger-border); background: var(--danger-dim); }
.lp-role-analyst-card { border-color: var(--accent-border); background: var(--accent-dim); }
.lp-role-viewer-card  { }

.lp-access-dot {
  width: 6px; height: 6px; border-radius: 50%; margin-bottom: 2px;
}
.lp-role-admin-dot   { background: var(--danger-bright); box-shadow: 0 0 6px var(--danger); }
.lp-role-analyst-dot { background: var(--accent);        box-shadow: 0 0 6px var(--accent-glow); }
.lp-role-viewer-dot  { background: var(--text-muted); }

.lp-access-role {
  font-family: var(--font-display); font-size: var(--text-xs);
  font-weight: 600; color: var(--text-head); letter-spacing: 0.04em;
}
.lp-access-desc {
  font-family: var(--font-mono); font-size: var(--text-xs);
  color: var(--text-muted); letter-spacing: 0.02em;
}

/* ── Responsive ── */
@media (max-width: 1100px) {
  .lp-brand-col { flex: 1; }
  .lp-auth-col  { flex: 1; }
  .lp-headline  { font-size: clamp(32px, 4vw, 52px); }
}

@media (max-width: 860px) {
  .lp-layout { flex-direction: column; }
  .lp-brand-col {
    flex: none; min-height: auto; padding: 32px 24px 28px;
    border-right: none; border-bottom: 1px solid var(--border-subtle);
  }
  .lp-auth-col { flex: none; padding: 28px 24px 36px; background: var(--bg-base); }
  .lp-brand-inner { width: 100%; max-width: 100%; }
  .lp-auth-inner { width: 100%; max-width: 520px; }
  .lp-stats { max-width: 480px; }
}

@media (max-width: 520px) {
  .lp-brand-col { padding: 24px 18px 22px; }
  .lp-auth-col  { padding: 22px 16px 30px; }
  .lp-headline  { font-size: clamp(36px, 12vw, 52px); }
  .lp-stats     { flex-direction: column; }
  .lp-stat      { border-right: none; border-bottom: 1px solid var(--border-subtle); }
  .lp-stat:last-child { border-bottom: none; }
  .lp-access-grid { grid-template-columns: 1fr; }
}
`;
