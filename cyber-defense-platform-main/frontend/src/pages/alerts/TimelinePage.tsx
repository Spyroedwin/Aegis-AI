// src/pages/alerts/TimelinePage.tsx
import { useOutletContext } from "react-router-dom";
import { AttackTimeline } from "../../components/visualizations/Attacktimeline";
import type { Alert } from "../../types/alert";

export function TimelinePage() {
  const { alerts } = useOutletContext<{ alerts: Alert[] }>();
  return <AttackTimeline alerts={alerts} fullHeight />;
}
