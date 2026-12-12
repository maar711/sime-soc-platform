/**
 * عميل API لمصادر السجلات — UC-03.
 *
 * يستخدم api.ts底层 — لا يستدعي fetch مباشرة.
 */

import { api } from './api'
import type {
  CollectorListResponse,
  LogSource,
  LogSourceDetail,
  LogSourceListResponse,
  LogSourceCreate,
  LogSourceUpdate,
  LogSourceConnectivityTest,
  ConnectivityTestResult,
  QuickSourceCreate,
  SourceDiscoveryResult,
  SourcePortProfile,
} from '../types/sources'

export const sourcesApi = {
  /** GET /api/v1/sources */
  list(params?: {
    search?: string
    source_type?: string
    status?: string
    enabled?: boolean
    asset_id?: string
    collector_type?: string
    page?: number
    page_size?: number
  }): Promise<LogSourceListResponse> {
    const qs = new URLSearchParams()
    if (params?.search) qs.set('search', params.search)
    if (params?.source_type) qs.set('source_type', params.source_type)
    if (params?.status) qs.set('status', params.status)
    if (params?.enabled !== undefined) qs.set('enabled', String(params.enabled))
    if (params?.asset_id) qs.set('asset_id', params.asset_id)
    if (params?.collector_type) qs.set('collector_type', params.collector_type)
    if (params?.page) qs.set('page', String(params.page))
    if (params?.page_size) qs.set('page_size', String(params.page_size))

    const query = qs.toString()
    return api.get<LogSourceListResponse>(`/sources${query ? `?${query}` : ''}`)
  },

  /** GET /api/v1/sources/collectors */
  collectors(): Promise<CollectorListResponse> {
    return api.get<CollectorListResponse>('/sources/collectors')
  },

  /** GET /api/v1/sources/:id */
  get(id: string): Promise<LogSourceDetail> {
    return api.get<LogSourceDetail>(`/sources/${id}`)
  },

  /** POST /api/v1/sources */
  create(payload: LogSourceCreate): Promise<LogSource> {
    return api.post<LogSource>('/sources', payload)
  },

  /** PATCH /api/v1/sources/:id */
  update(id: string, payload: LogSourceUpdate): Promise<LogSource> {
    return api.patch<LogSource>(`/sources/${id}`, payload)
  },

  /** DELETE /api/v1/sources/:id */
  delete(id: string): Promise<void> {
    return api.delete(`/sources/${id}`)
  },

  /** POST /api/v1/sources/:id/enable */
  enable(id: string): Promise<LogSource> {
    return api.post<LogSource>(`/sources/${id}/enable`, undefined)
  },

  /** POST /api/v1/sources/:id/disable */
  disable(id: string): Promise<LogSource> {
    return api.post<LogSource>(`/sources/${id}/disable`, undefined)
  },

  /** POST /api/v1/sources/:id/test-connectivity */
  testConnectivity(id: string): Promise<ConnectivityTestResult> {
    return api.post<ConnectivityTestResult>(`/sources/${id}/test-connectivity`, undefined)
  },

  /** POST /api/v1/sources/test-connectivity */
  testConnectivityProposed(
    payload: LogSourceConnectivityTest,
  ): Promise<ConnectivityTestResult> {
    return api.post<ConnectivityTestResult>('/sources/test-connectivity', payload)
  },

  /** GET /api/v1/sources/port-profiles */
  portProfiles(): Promise<{ profiles: Record<string, SourcePortProfile[]> }> {
    return api.get<{ profiles: Record<string, SourcePortProfile[]> }>('/sources/port-profiles')
  },

  /** POST /api/v1/sources/discover */
  discover(payload: { source_type: string; endpoint: string; timeout_sec?: number }): Promise<SourceDiscoveryResult> {
    return api.post<SourceDiscoveryResult>('/sources/discover', payload)
  },

  /** POST /api/v1/sources/quick */
  quickCreate(payload: QuickSourceCreate): Promise<LogSource> {
    return api.post<LogSource>('/sources/quick', payload)
  },
}