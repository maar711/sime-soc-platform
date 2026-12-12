/** عميل منتج بيانات المشروع 1 — العقود وSLO وصحة التسليم. */

import { api } from './api'

export type GateStatus = 'pass' | 'warn' | 'fail' | 'no_data'

export interface ContractInfo {
  name: string
  version: string
  schema: string
  status: string
  owner: string
  consumers: string[]
  compatibility: string
  description: string | null
  schema_id: string | null
  schema_title: string | null
  schema_sha256: string
}

export interface ContractList {
  registry_version: string
  contract_count: number
  contracts: ContractInfo[]
  generated_at: string
}

export interface QualityGate {
  name: string
  target: string
  actual: number
  status: GateStatus
  detail: string
}

export interface QualityGateResponse {
  window: { hours: number; from: string; to: string }
  status: GateStatus | 'no_data'
  totals: { raw: number; normalized: number; dlq: number; processed: number }
  rates: {
    normalization_success_percent: number
    dlq_rate_percent: number
    valid_event_percent: number
    raw_to_normalized_percent: number
  }
  quality_status: Record<string, number>
  quality_by_source: Record<string, Record<string, number>>
  sources: { raw: string[]; normalized: string[]; missing: string[] }
  gates: QualityGate[]
  contract_version: string
  generated_at: string
}

export interface HandoffSubscriptionHealth {
  id: string
  name: string
  consumer: string
  resource: string
  channel: string
  is_active: boolean
  state: 'healthy' | 'failing' | 'stale' | 'pending' | 'disabled'
  last_status: string
  last_delivery_at: string | null
  last_attempt_at: string | null
  cursor_updated_at: string | null
  lag_seconds: number | null
  failures: number
  consecutive_failures: number
  last_error: string | null
}

export interface HandoffHealth {
  status: GateStatus
  contract_version: string
  summary: {
    total: number
    active: number
    healthy: number
    failing: number
    stale: number
    pending: number
    disabled: number
    last_delivery_at: string | null
  }
  subscriptions: HandoffSubscriptionHealth[]
  generated_at: string
}

export interface SloSnapshot {
  status: GateStatus
  window: { hours: number; from: string; to: string }
  contract_version: string
  throughput: {
    normalized_eps: number
    normalized_events: number
    raw_events: number
  }
  alerts: {
    total: number
    by_severity: Record<string, number>
    alerts_per_event: number
  }
  quality_gate: QualityGateResponse
  handoff: HandoffHealth
  slos: Array<{
    name: string
    target: string
    actual: number
    status: GateStatus
  }>
  generated_at: string
}

export const dataProductsApi = {
  contracts: () => api.get<ContractList>('/data-products/contracts'),
  slo: (windowHours = 24) =>
    api.get<SloSnapshot>(`/data-products/slo?window_hours=${windowHours}`),
  qualityGate: (windowHours = 24) =>
    api.get<QualityGateResponse>(`/data-products/quality-gate?window_hours=${windowHours}`),
  handoffHealth: (includeInactive = false) =>
    api.get<HandoffHealth>(
      `/data-products/handoff/health?include_inactive=${includeInactive ? 'true' : 'false'}`
    ),
}
