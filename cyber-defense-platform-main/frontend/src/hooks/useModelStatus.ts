// src/hooks/useModelStatus.ts
import { useEffect, useRef, useState } from "react";
import { getModelStats } from "../api/modelApi";
import { IS_MOCK_AUTH } from "../api/mockAuth";
import { MOCK_MODEL_STATS } from "../api/mockData";
import type { ModelStats } from "../types/model";

const POLL_INTERVAL_MS = 60_000;

interface UseModelStatusResult {
  stats: ModelStats | null;
  loading: boolean;
  error: string | null;
  lastUpdated: Date | null;
  refresh: () => void;
}

export function useModelStatus(): UseModelStatusResult {
  const [stats, setStats] = useState<ModelStats | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  async function fetchStats() {
    try {
      const data = IS_MOCK_AUTH
        ? await Promise.resolve(MOCK_MODEL_STATS)
        : await getModelStats();
      setStats(data);
      setError(null);
      setLastUpdated(new Date());
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to load model stats",
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    fetchStats();
    intervalRef.current = setInterval(fetchStats, POLL_INTERVAL_MS);
    return () => {
      if (intervalRef.current) clearInterval(intervalRef.current);
    };
  }, []);

  return { stats, loading, error, lastUpdated, refresh: fetchStats };
}
