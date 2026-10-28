// src/context/AegisChatContext.tsx
import { createContext, useContext, useRef, useState, type ReactNode } from "react";
import type { Alert } from "../types/alert";
import type { Incident } from "../types/incident";

export interface AlertContext {
  latestAlert: Alert | null;
  latestRiskScore: number | null;
  latestAction: string | null;
}

// Live page snapshot — any page can push its data here
export interface PageSnapshot {
  pageName?: string;              // e.g. "Incidents", "Alerts", "HITL Queue"
  incidents?: Incident[];
  alerts?: Alert[];
  modelStats?: Record<string, unknown>;
  hitlQueue?: Array<{ action: string; target: string; risk_score: number }>;
}

interface AegisChatCtx {
  sendPrompt: (prompt: string) => void;
  onPrompt: (cb: (p: string) => void) => () => void;
  setAlertContext: (ctx: Partial<AlertContext>) => void;
  alertContext: AlertContext;
  setPageSnapshot: (snap: PageSnapshot) => void;
  pageSnapshot: PageSnapshot;
}

const Ctx = createContext<AegisChatCtx | null>(null);

export function AegisChatProvider({ children }: { children: ReactNode }) {
  const listeners = useRef<Set<(p: string) => void>>(new Set());
  const [alertContext, setAlertContextState] = useState<AlertContext>({
    latestAlert: null, latestRiskScore: null, latestAction: null,
  });
  const [pageSnapshot, setPageSnapshotState] = useState<PageSnapshot>({});

  function sendPrompt(prompt: string) {
    listeners.current.forEach(cb => cb(prompt));
  }
  function onPrompt(cb: (p: string) => void) {
    listeners.current.add(cb);
    return () => { listeners.current.delete(cb); };
  }
  function setAlertContext(ctx: Partial<AlertContext>) {
    setAlertContextState(prev => ({ ...prev, ...ctx }));
  }
  function setPageSnapshot(snap: PageSnapshot) {
    setPageSnapshotState(snap);
  }

  return (
    <Ctx.Provider value={{ sendPrompt, onPrompt, setAlertContext, alertContext, setPageSnapshot, pageSnapshot }}>
      {children}
    </Ctx.Provider>
  );
}

export function useAegisChat() {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useAegisChat must be used inside AegisChatProvider");
  return ctx;
}
