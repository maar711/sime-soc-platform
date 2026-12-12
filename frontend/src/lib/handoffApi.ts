import { api } from './api'

export interface HandoffSubscription {
  id: string
  name: string
  consumer: string
  resource: 'events' | 'alerts' | 'raw_events'
  channel: string
  format: string
  filters: Record<string, unknown>
  cursor: string | null
  target_url: string | null
  secret_ref: string | null
  is_active: boolean
  last_status: string | null
  last_delivery_at: string | null
  last_attempt_at: string | null
  failures: number
  consecutive_failures: number
  last_error: string | null
  disabled_at: string | null
  disabled_reason: string | null
  created_by: string | null
  created_at: string | null
}

export interface ReplayPayload {
  time_from: string
  time_to: string
  consumer: string
  resource?: 'events' | 'alerts' | 'raw_events'
  format?: string
  limit?: number
  offset?: number
}

export interface ReplayResponse {
  items: Array<Record<string, unknown>>
  total: number
  offset: number
  limit: number
  has_next: boolean
}

export interface ReplayDeliveryTarget {
  subscription_id: string | null
  target_url: string | null
  status:
    | 'delivered'
    | 'connected_only'
    | 'connected_not_deliverable'
    | 'unreachable'
    | 'not_configured'
    | 'no_subscription'
    | 'delivery_failed'
    | 'rejected'
  http_status?: number
  count?: number
  error?: string | null
  message?: string
}

export interface ReplayDeliveryResponse extends ReplayResponse {
  backup_path: string | null
  delivered_count: number
  connected_targets: number
  delivery_requested: boolean
  honest_status: 'delivered' | 'connected_only' | 'backup_only' | 'not_connected'
  targets: ReplayDeliveryTarget[]
}

export const handoffApi = {
  listSubscriptions: (includeInactive = true): Promise<HandoffSubscription[]> =>
    api.get<HandoffSubscription[]>(`/handoff/subscriptions?include_inactive=${includeInactive}`),

  getSubscription: (id: string): Promise<HandoffSubscription> =>
    api.get<HandoffSubscription>(`/handoff/subscriptions/${id}`),

  createSubscription: (payload: {
    name: string
    consumer: string
    channel: string
    filters: Record<string, unknown>
    format?: string
    resource?: 'events' | 'alerts' | 'raw_events'
    target_url?: string | null
    secret_ref?: string | null
  }): Promise<HandoffSubscription> =>
    api.post<HandoffSubscription>('/handoff/subscriptions', payload),

  updateSubscription: (
    id: string,
    payload: {
      name?: string
      filters?: Record<string, unknown>
      format?: string
      resource?: 'events' | 'alerts' | 'raw_events'
      target_url?: string | null
      secret_ref?: string | null
      is_active?: boolean
    }
  ): Promise<HandoffSubscription> =>
    api.patch<HandoffSubscription>(`/handoff/subscriptions/${id}`, payload),

  deactivateSubscription: (id: string): Promise<{ status: string }> =>
    api.delete<{ status: string }>(`/handoff/subscriptions/${id}`),

  acknowledgeCursor: (id: string, cursor: string): Promise<{ id: string; cursor: string; last_status: string }> =>
    api.post<{ id: string; cursor: string; last_status: string }>(`/handoff/subscriptions/${id}/cursor`, { cursor }),

  replayHistorical: (payload: ReplayPayload): Promise<ReplayResponse> =>
    api.post<ReplayResponse>('/handoff/replay', payload),

  deliverReplay: (
    payload: ReplayPayload & { create_backup?: boolean; deliver?: boolean },
  ): Promise<ReplayDeliveryResponse> =>
    api.post<ReplayDeliveryResponse>('/handoff/replay/deliver', payload),
}
