// src/types/model.ts
// NOTE: false_positive_rate, false_negative_rate, last_retrain, incidents_open
// are not yet returned by the backend. Marked optional so ModelStatsCard
// can render gracefully with fallbacks until the backend adds them.

export interface ModelStats {
  accuracy: number;
  false_positive_rate?: number;
  false_negative_rate?: number;
  model_version: string;
  last_retrain?: string; // ISO 8601
  training_active: boolean;
  alerts_today: number;
  incidents_open?: number;
  // extras the backend currently sends
  models_loaded?: boolean;
  attack_types?: string[];
}
