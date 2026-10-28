// src/pages/ForgotPasswordPage.tsx
import { type ChangeEvent, type FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { mockForgotPassword, IS_MOCK_AUTH } from "../api/mockAuth";
import { BASE_URL } from "../api/apiClient";

export function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setLoading(true);
    if (IS_MOCK_AUTH) {
      await mockForgotPassword(email);
    } else {
      try {
        await fetch(`${BASE_URL}/auth/forgot-password`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email }),
        });
        // Always show success (prevents account enumeration — backend does the same)
      } catch {
        // Swallow network errors — still show success to prevent enumeration
      }
    }
    setLoading(false);
    setSubmitted(true);
  }

  return (
    <>
      <style>{CSS}</style>
      <div className="fp-root">
        <div className="fp-grid" />
        <div className="fp-orb fp-orb1" />
        <div className="fp-orb fp-orb2" />

        <div className="fp-center">
          <p className="fp-eyebrow">farhaankhan.dev</p>

          <div className="fp-card">
            <span className="fp-cor fp-ctl" />
            <span className="fp-cor fp-ctr" />
            <span className="fp-cor fp-cbl" />
            <span className="fp-cor fp-cbr" />

            {submitted ? (
              <div className="fp-done">
                <div className="fp-done-icon">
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
                <p className="fp-done-title">Check your inbox</p>
                <p className="fp-done-sub">
                  If an account exists for <strong>{email}</strong>, a reset
                  link has been sent.
                </p>
                <Link to="/login" className="fp-back-btn">
                  ← Back to login
                </Link>
              </div>
            ) : (
              <>
                <div className="fp-header">
                  <div className="fp-key-icon">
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
                      <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" />
                    </svg>
                  </div>
                  <div>
                    <p className="fp-title">Reset Password</p>
                    <p className="fp-sub">
                      Enter your email to receive a reset link
                    </p>
                  </div>
                </div>

                <form onSubmit={handleSubmit} noValidate>
                  <div className="fp-field">
                    <label htmlFor="fp-email">Email Address</label>
                    <input
                      id="fp-email"
                      type="email"
                      placeholder="operator@domain.com"
                      autoComplete="email"
                      required
                      value={email}
                      onChange={(e: ChangeEvent<HTMLInputElement>) =>
                        setEmail(e.target.value)
                      }
                    />
                  </div>

                  <button className="fp-btn" type="submit" disabled={loading}>
                    {loading && (
                      <span className="fp-spinner" aria-hidden="true" />
                    )}
                    {loading ? "Sending…" : "Send reset link →"}
                  </button>
                </form>

                <div className="fp-footer">
                  <Link to="/login" className="fp-link">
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
.fp-root {
  min-height: 100vh;
  background: var(--bg-base);
  display: flex;
  align-items: center;
  justify-content: center;
  position: relative;
  overflow: hidden;
  padding: 24px;
}

.fp-grid {
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(rgba(0,212,232,0.03) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,212,232,0.03) 1px, transparent 1px);
  background-size: 40px 40px;
  animation: fpGridMove 20s linear infinite;
  pointer-events: none;
}

@keyframes fpGridMove {
  0% { background-position: 0 0; }
  100% { background-position: 40px 40px; }
}

.fp-orb {
  position: absolute;
  border-radius: 50%;
  filter: blur(100px);
  pointer-events: none;
}

.fp-orb1 {
  width: 600px; height: 600px;
  background: var(--accent);
  top: -200px; right: -150px;
  opacity: 0.08;
  animation: fpPulse 9s ease-in-out infinite;
}

.fp-orb2 {
  width: 500px; height: 500px;
  background: var(--danger);
  bottom: -200px; left: -150px;
  opacity: 0.07;
  animation: fpPulse 12s ease-in-out infinite reverse;
}

@keyframes fpPulse {
  0%, 100% { transform: scale(1); }
  50% { transform: scale(1.1); }
}

.fp-center {
  position: relative;
  z-index: 1;
  width: min(100%, 420px);
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 16px;
}

.fp-eyebrow {
  font-family: var(--font-mono);
  font-size: 12px;
  letter-spacing: 0.22em;
  text-transform: uppercase;
  color: var(--accent);
  opacity: 0.6;
  margin: 0;
}

.fp-card {
  position: relative;
  width: 100%;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: 2px;
  padding: 36px 32px 28px;
  animation: fpFadeUp 0.4s ease both;
}

@keyframes fpFadeUp {
  from { opacity: 0; transform: translateY(10px); }
  to   { opacity: 1; transform: translateY(0); }
}

.fp-cor {
  position: absolute;
  width: 10px; height: 10px;
  border-color: rgba(0,212,232,0.3);
  border-style: solid;
}
.fp-ctl { top: -1px; left: -1px;  border-width: 1px 0 0 1px; }
.fp-ctr { top: -1px; right: -1px; border-width: 1px 1px 0 0; }
.fp-cbl { bottom: -1px; left: -1px;  border-width: 0 0 1px 1px; }
.fp-cbr { bottom: -1px; right: -1px; border-width: 0 1px 1px 0; }

.fp-header {
  display: flex;
  align-items: center;
  gap: 14px;
  margin-bottom: 26px;
}

.fp-key-icon {
  width: 44px; height: 44px;
  background: rgba(0,212,232,0.06);
  border: 1px solid rgba(0,212,232,0.15);
  border-radius: 2px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.fp-title {
  font-family: var(--font-sans);
  font-size: 22px;
  font-weight: 700;
  color: var(--text-head);
  margin: 0 0 2px;
}

.fp-sub {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  letter-spacing: 0.06em;
  margin: 0;
}

.fp-field {
  margin-bottom: 18px;
}

.fp-field label {
  display: block;
  font-family: var(--font-mono);
  font-size: 11px;
  letter-spacing: 0.15em;
  text-transform: uppercase;
  color: var(--text-muted);
  margin-bottom: 8px;
}

.fp-field input {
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

.fp-field input:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(0,212,232,0.06);
  background: rgba(0,212,232,0.04);
}

.fp-field input::placeholder { color: var(--text-soft); }

.fp-btn {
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

.fp-btn:hover:not(:disabled) {
  opacity: 0.9;
  box-shadow: 0 0 28px rgba(0,212,232,0.3);
}

.fp-btn:disabled { opacity: 0.35; cursor: not-allowed; }

.fp-spinner {
  display: inline-block;
  width: 11px; height: 11px;
  border: 2px solid rgba(8,12,20,0.25);
  border-top-color: var(--bg-base);
  border-radius: 50%;
  animation: fpSpin 0.65s linear infinite;
}

@keyframes fpSpin { to { transform: rotate(360deg); } }

.fp-footer {
  margin-top: 18px;
  padding-top: 14px;
  border-top: 1px solid var(--border-subtle);
  text-align: center;
}

.fp-link {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-muted);
  text-decoration: none;
  letter-spacing: 0.05em;
  transition: color 0.15s;
}

.fp-link:hover { color: var(--accent); }

/* success */
.fp-done {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
  padding: 16px 0 8px;
  text-align: center;
  animation: fpFadeUp 0.3s ease both;
}

.fp-done-icon {
  width: 52px; height: 52px;
  border: 1px solid rgba(0,212,232,0.3);
  border-radius: 50%;
  background: rgba(0,212,232,0.06);
  display: flex; align-items: center; justify-content: center;
  animation: fpPop 0.4s cubic-bezier(0.34,1.56,0.64,1) both;
}

@keyframes fpPop {
  from { transform: scale(0.5); opacity: 0; }
  to   { transform: scale(1); opacity: 1; }
}

.fp-done-title {
  font-family: var(--font-sans);
  font-size: 20px;
  font-weight: 700;
  color: var(--text-head);
  margin: 0;
}

.fp-done-sub {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-muted);
  line-height: 1.6;
  margin: 0;
  max-width: 280px;
}

.fp-done-sub strong { color: var(--text-head); }

.fp-back-btn {
  margin-top: 6px;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--accent);
  text-decoration: none;
  letter-spacing: 0.05em;
  transition: opacity 0.15s;
}

.fp-back-btn:hover { opacity: 0.8; }
`;
