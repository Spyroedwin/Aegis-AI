// src/pages/alerts/MapPage.tsx
import { useOutletContext } from "react-router-dom";
import { ThreatMap } from "../../components/visualizations/ThreatMap";
import type { Alert } from "../../types/alert";

export function MapPage() {
  const { alerts } = useOutletContext<{ alerts: Alert[] }>();
  return <ThreatMap alerts={alerts} fullHeight />;
}
