/**
 * واجهة API للأصول.
 */

import { api } from './api'

export interface AssetListItem {
  id: string
  name: string
  asset_type: string
  criticality: number
  environment: string
  status: string
  display_name: string | null
  created_at: string
  fqdn?: string | null
  subtype?: string | null
  site?: string | null
  rack?: string | null
  room?: string | null
  network_zone?: string | null
  vlan?: number | null
  network_segment?: string | null
  ip_addresses?: string[]
  mac_addresses?: string[]
  hostnames?: string[]
}

export interface AssetListResponse {
  items: AssetListItem[]
  total: number
}

interface ListParams {
  search?: string
  asset_type?: string
  status?: string
  environment?: string
  page?: number
  page_size?: number
}

export const assetsApi = {
  async list(params: ListParams = {}): Promise<AssetListResponse> {
    const query = new URLSearchParams()
    if (params.search) query.set('search', params.search)
    if (params.asset_type) query.set('asset_type', params.asset_type)
    if (params.status) query.set('status', params.status)
    if (params.environment) query.set('environment', params.environment)
    if (params.page) query.set('page', String(params.page))
    if (params.page_size) query.set('page_size', String(params.page_size))

    const search = query.toString()
    return api.get<AssetListResponse>(`/assets${search ? `?${search}` : ''}`)
  },
  create: (payload: Partial<AssetListItem> & { name: string }) =>
    api.post<AssetListItem>('/assets', payload),  update: (id: string, payload: Record<string, unknown>) =>
    api.patch<AssetListItem>(`/assets/${id}`, payload),
  remove: (id: string) => api.delete<void>(`/assets/${id}`),
}
