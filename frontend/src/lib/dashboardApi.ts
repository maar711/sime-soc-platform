/**
 * Dashboard API client — Phase 15.
 * يستخدم الـ wrapper المشترك `api` — وحدة الوسيلة الوحيدة للخادم؛ فيحصل
 * تلقائياً على معالجة الأخطاء الموحّدة ومعرّف الطلب وترويسة المصادقة.
 */
import { api } from './api'

export interface DashboardResponse {
  event_volume: Array<{ timestamp: string; count: number }>
  events_by_severity: Array<{ severity: string; count: number }>
  events_by_source: Array<{ source: string; count: number }>
  asset_status: { total: number; active: number; inactive: number; unknown: number }
  log_source_health: { total: number; active: number; inactive: number; unverified: number; failed: number }
  alert_summary: { total: number; new: number; acknowledged: number; in_progress: number; closed: number; false_positive: number }
  recent_alerts: RecentAlert[]
  recent_events: EventSummary[]
  failed_auth_events: FailedAuthEvent[]
  data_quality: { total_dlq: number; pending: number; resolved: number }
  es_available: boolean
  topology: TopologyResponse
  pipeline: PipelineResponse
  activity: ActivityItem[]
}

export interface TopologyNode {
  id: string
  label: string
  sublabel?: string
  kind: 'core' | 'device' | 'source' | 'storage' | 'index' | 'project'
  events: number
  status: 'online' | 'active' | 'silent' | 'failed' | string
  meta?: Record<string, unknown>
}

export interface TopologyEdge {
  from: string
  to: string
  events: number
  kind: string
}

export interface TopologyResponse {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
  unregistered?: TopologyNode[]
  total_events: number
  generated_at?: string
}

export interface PipelineStage {
  id: string
  label: string
  description: string
  count: number
  status: string
  icon: string
}

export interface PipelineResponse {
  stages: PipelineStage[]
  events_per_second: number
  dlq_pending: number
  handoff_active: number
  handoff_confirmed: number
  es_online: boolean
  generated_at?: string
}

export interface ActivityItem {
  id: string
  kind: 'api' | 'ingest' | 'alert' | string
  method: string
  target: string
  status: string
  actor: string
  timestamp: string | null
  detail: string
  duration_ms?: number | null
}

export interface RecentAlert {
  alert_id: string
  title: string
  severity: string
  status: string
  risk_score: number
  first_seen: string
  asset_name: string | null
}

export interface EventSummary {
  event_id: string
  timestamp: string
  source: string
  event_type: string
  severity: string
  message?: string
}

export interface FailedAuthEvent {
  timestamp?: string
  "@timestamp"?: string
  event?: { action?: string; severity?: string }
  source?: { ip?: string; name?: string }
  user?: { name?: string }
  message?: string
  _id?: string
}

interface DashboardParams {
  time_from?: string
  time_to?: string
  interval?: string
}

function buildQuery(params: DashboardParams): string {
  const query = new URLSearchParams()
  if (params.time_from) query.set('time_from', params.time_from)
  if (params.time_to) query.set('time_to', params.time_to)
  if (params.interval) query.set('interval', params.interval)
  const s = query.toString()
  return s ? `?${s}` : ''
}

export const dashboardApi = {
  async getDashboard(params: DashboardParams = {}): Promise<DashboardResponse> {
    return api.get<DashboardResponse>(`/dashboard${buildQuery(params)}`)
  },

  async getEventVolume(time_from: string, time_to: string, interval = '1h') {
    return api.get(`/dashboard/events/volume?${new URLSearchParams({ time_from, time_to, interval })}`)
  },

  async getEventsBySeverity(time_from?: string, time_to?: string) {
    const query = new URLSearchParams()
    if (time_from) query.set('time_from', time_from)
    if (time_to) query.set('time_to', time_to)
    return api.get(`/dashboard/events/by-severity?${query}`)
  },

  async getEventsBySource(time_from?: string, time_to?: string) {
    const query = new URLSearchParams()
    if (time_from) query.set('time_from', time_from)
    if (time_to) query.set('time_to', time_to)
    return api.get(`/dashboard/events/by-source?${query}`)
  },

  async getAlertSummary() {
    return api.get('/dashboard/alerts/summary')
  },

  async getAssetStatus() {
    return api.get('/dashboard/assets/status')
  },

  async getSourceHealth() {
    return api.get('/dashboard/sources/health')
  },

  async getDataQuality() {
    return api.get('/dashboard/quality')
  },
}