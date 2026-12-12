import { api } from './api'

export type AlertStatus = 'new' | 'acknowledged' | 'in_progress' | 'closed' | 'false_positive' | 'suppressed'
export type AlertCloseReason =
  | 'false_positive'
  | 'true_positive_resolved'
  | 'true_positive_escalated'
  | 'duplicate'
  | 'accepted_risk'
  | 'benign_activity'

export interface AlertItem {
  alert_id: string
  event_id: string
  rule_id: string
  title: string
  description: string | null
  severity: string
  risk_score: number
  status: AlertStatus
  occurrence_count: number
  first_seen: string | null
  last_seen: string | null
  asset_id: string | null
  assignee_id: string | null
  sla_breached: boolean
  tags: string[]
}

export interface AlertQueueResponse {
  items: AlertItem[]
  total: number
  page: number
  page_size: number
}

export interface AlertNote {
  id: number
  alert_id: string
  user_id: string
  body: string
  created_at: string | null
}

export interface RelayAlertResult {
  alert_id: string
  status: string
  queued_at: string
  subscriptions: number
  webhook_subscriptions: number
  pull_subscriptions: number
  queued: boolean
  message: string
}

interface AlertListParams {
  status?: AlertStatus
  severity?: string
  page?: number
  page_size?: number
}

export const alertsApi = {
  list(params: AlertListParams = {}): Promise<AlertQueueResponse> {
    const query = new URLSearchParams()
    if (params.status) query.set('status', params.status)
    if (params.severity) query.set('severity', params.severity)
    if (params.page) query.set('page', String(params.page))
    if (params.page_size) query.set('page_size', String(params.page_size))
    const search = query.toString()
    return api.get<AlertQueueResponse>(`/alerts${search ? `?${search}` : ''}`)
  },

  acknowledge(alertId: string, comment?: string): Promise<AlertItem> {
    return api.post<AlertItem>(`/alerts/${encodeURIComponent(alertId)}/acknowledge`, { comment })
  },

  close(
    alertId: string,
    reason: AlertCloseReason,
    comment?: string
  ): Promise<AlertItem> {
    return api.post<AlertItem>(`/alerts/${encodeURIComponent(alertId)}/close`, {
      reason,
      comment,
      fp_label: reason === 'false_positive' ? 'false_positive' : undefined,
    })
  },

  listNotes(alertId: string): Promise<AlertNote[]> {
    return api.get<AlertNote[]>(`/alerts/${encodeURIComponent(alertId)}/notes`)
  },

  addNote(alertId: string, body: string): Promise<AlertNote> {
    return api.post<AlertNote>(`/alerts/${encodeURIComponent(alertId)}/notes`, { body })
  },

  relay(alertId: string): Promise<RelayAlertResult> {
    return api.post<RelayAlertResult>(`/alerts/${encodeURIComponent(alertId)}/relay`)
  },
}
