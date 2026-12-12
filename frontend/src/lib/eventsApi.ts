/**
 * Events API client — Phase 16 / UC-05.
 */

import { api } from './api'

export interface EventItem {
  event_id: string
  timestamp: string | null
  source: string
  source_type: string | null
  asset_id: string | null
  hostname: string | null
  event_type: string
  event_category: string | null
  action: string | null
  severity: string
  outcome: string | null
  username: string | null
  source_ip: string | null
  destination_ip: string | null
  destination_port: number | null
  message: string | null
  quality_status: string | null
  raw_event: Record<string, unknown> | null
  log_source_id: string | null
  parser: string | null
}

export interface EventListResponse {
  items: EventItem[]
  total: number
  page: number
  page_size: number
  has_next: boolean
}

export interface EventSearchParams {
  time_from?: string
  time_to?: string
  source?: string
  asset_id?: string
  hostname?: string
  severity?: string
  event_type?: string
  event_category?: string
  username?: string
  source_ip?: string
  destination_ip?: string
  action?: string
  outcome?: string
  quality_status?: string
  search?: string
  page?: number
  page_size?: number
}

function buildQuery(params: EventSearchParams): URLSearchParams {
  const q = new URLSearchParams()
  const entries = Object.entries(params).filter(([, v]) => v !== undefined && v !== '')
  for (const [k, v] of entries) {
    q.set(k, String(v))
  }
  return q
}

export const eventsApi = {
  async search(params: EventSearchParams): Promise<EventListResponse> {
    return api.get<EventListResponse>(`/events?${buildQuery(params)}`)
  },

  async getDetail(eventId: string): Promise<EventItem> {
    return api.get<EventItem>(`/events/${encodeURIComponent(eventId)}`)
  },

  async getRecent(limit = 20): Promise<EventItem[]> {
    return api.get<EventItem[]>(`/events/recent?limit=${limit}`)
  },

  async getFailedAuth(time_from?: string, time_to?: string, limit = 20) {
    const q = new URLSearchParams({ limit: String(limit) })
    if (time_from) q.set('time_from', time_from)
    if (time_to) q.set('time_to', time_to)
    return api.get(`/events/special/failed-auth?${q}`)
  },
}