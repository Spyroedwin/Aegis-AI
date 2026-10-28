// src/hooks/useAlertSocket.ts
import { useEffect, useRef, useState } from "react";
import { createAlertSocket } from "../api/websocket";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { generateMockAlerts } from "../api/mockData";
import type { Alert } from "../types/alert";

const MAX_BUFFER = 200;

interface UseAlertSocketResult {
  alerts: Alert[];
  connected: boolean;
  error: string | null;
}

export function useAlertSocket(): UseAlertSocketResult {
  const [alerts, setAlerts] = useState<Alert[]>(() =>
    IS_MOCK_AUTH ? generateMockAlerts(40) : [],
  );
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    if (IS_MOCK_AUTH) return;

    let ws: WebSocket;
    try {
      ws = createAlertSocket({
        onAlert: (alert) => {
          setAlerts((prev) => {
            const next = [alert, ...prev];
            return next.length > MAX_BUFFER ? next.slice(0, MAX_BUFFER) : next;
          });
        },
        onError: () => {
          setError("WebSocket error — reconnect in 5s");
          setConnected(false);
        },
        onClose: () => setConnected(false),
      });

      ws.onopen = () => {
        setConnected(true);
        setError(null);
      };

      wsRef.current = ws;
    } catch (err) {
      // Defer state update out of the synchronous effect body
      // to satisfy react-hooks/set-state-in-effect
      const msg = err instanceof Error ? err.message : "Socket failed";
      setTimeout(() => setError(msg), 0);
    }

    return () => {
      wsRef.current?.close();
      wsRef.current = null;
    };
  }, []);

  return { alerts, connected, error };
}
