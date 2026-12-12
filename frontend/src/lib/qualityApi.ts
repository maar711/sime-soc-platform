import { api } from './api'

export interface DlqItem {
  id: string
  event_id: string
  source_type: string | null
  validation_status: string
  reason: string
  message: string | null
  payload: Record<string, unknown> | null
  schema_errors: unknown[]
  retry_count: number
  resolved: boolean
  created_at: string | null
}

export interface DlqListResponse {
  items: DlqItem[]
  total: number
  page: number
  page_size: number
}

export const qualityApi = {
  stats: () => api.get<{ total: number; pending: number; by_validation_status: Record<string, number>; top_sources: Record<string, number> }>('/quality/dlq/stats'),
  list: (params: { resolved?: boolean; page?: number; page_size?: number }) => {
    const search = new URLSearchParams()
    if (params.resolved !== undefined) search.set('resolved', String(params.resolved))
    if (params.page) search.set('page', String(params.page))
    if (params.page_size) search.set('page_size', String(params.page_size))
    const suffix = search.toString()
    return api.get<DlqListResponse>(`/quality/dlq${suffix ? `?${suffix}` : ''}`)
  },
  reprocess: (id: string) => api.post<{ id: string; resolved: boolean; retry_count: number }>(`/quality/dlq/${id}/reprocess`),
  remove: (id: string) => api.delete<{ id: string; event_id: string; deleted: boolean }>(`/quality/dlq/${id}`),
}
