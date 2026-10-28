// src/components/alerts/alertFilters.ts
// Non-component exports split out of AlertFilterPanel.tsx to satisfy
// eslint(react-refresh/only-export-components)

import type { AlertSeverity, AlertType } from "../../types/alert";

export interface AlertFilters {
  severity: AlertSeverity | "all";
  type: AlertType | "all";
  search: string;
}

export const DEFAULT_FILTERS: AlertFilters = {
  severity: "all",
  type: "all",
  search: "",
};
