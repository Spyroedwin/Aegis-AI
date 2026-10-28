// src/api/websocket.ts
// ─────────────────────────────────────────────────────────────
// WS route is now mounted at app level in main.py:
//   @app.websocket("/v1/ws/alerts")
// Path matches the OpenAPI contract exactly.
// ─────────────────────────────────────────────────────────────

import type { Alert } from "../types/alert";
import { BASE_WS, getToken } from "./apiClient";

const WS_PATH = "/ws/alerts"; // contract-canonical path

export type AlertHandler = (alert: Alert) => void;
export type ErrorHandler = (event: Event) => void;
export type CloseHandler = (event: CloseEvent) => void;

export interface AlertSocketOptions {
  onAlert: AlertHandler;
  onError?: ErrorHandler;
  onClose?: CloseHandler;
}

export function createAlertSocket(opts: AlertSocketOptions): WebSocket {
  const token = getToken();
  if (!token) throw new Error("No auth token — cannot open alert socket");

  const url = `${BASE_WS}${WS_PATH}?token=${encodeURIComponent(token)}`;
  const ws = new WebSocket(url);

  ws.onmessage = (event: MessageEvent) => {
    try {
      const alert = JSON.parse(event.data as string) as Alert;
      opts.onAlert(alert);
    } catch {
      // ignore malformed frames
    }
  };

  if (opts.onError) ws.onerror = opts.onError;
  if (opts.onClose) ws.onclose = opts.onClose;

  return ws;
}
