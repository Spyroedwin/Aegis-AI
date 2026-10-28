// src/pages/alerts/AnomalyPage.tsx
import { useOutletContext } from "react-router-dom";
import { TrafficAnomalyGraph } from "../../components/visualizations/TrafficAnamolyGraph";
import type { Alert } from "../../types/alert";

export function AnomalyPage() {
  const { alerts } = useOutletContext<{ alerts: Alert[] }>();
  return <TrafficAnomalyGraph alerts={alerts} fullHeight />;
}
