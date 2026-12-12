/**
 * دوال الوصول لنقاط نهاية النظام.
 *
 * كل نقطة نهاية في الخادم لها دالة واحدة هنا — لا استدعاء مسار نصي خارج
 * هذا الملف. هكذا يكفي تغيير مسار في مكان واحد عند ترقية الـ API.
 */

import { api } from './api'
import type {
  HealthResponse,
  InfoResponse,
  LivenessResponse,
  ReadinessResponse,
  VersionResponse,
} from '../types/system'

export const systemApi = {
  settings: () => api.get<Array<{
    key: string
    value_type: string
    value: unknown
    category: string
    description: string | null
    is_editable: boolean
  }>>('/system/settings'),
  updateSetting: (key: string, value: unknown) =>
    api.put(`/system/settings/${encodeURIComponent(key)}`, { value }),
  integrations: () => api.get<Array<{
    id: string
    code: string
    name: string
    kind: string
    status: string
    is_enabled: boolean
    config: Record<string, object>
    secret_ref: string | null
    last_checked_at: string | null
  }>>('/system/integrations'),
  /** خريطة الجداول التي تمر عليها الفهرسة والفك والتوحيد والتسليم. */
  dataLineage: () => api.get<{
    contract: string
    handoff_contract: string
    total_tables: number
    handoff_tables: string[]
    tables: Array<{
      table: string
      rows: number
      domain: string
      purpose: string
      handoff_relevant: boolean
      empty: boolean
    }>
  }>('/system/data-lineage'),

  /** حالة حزمة الأدوات: Elasticsearch وKibana وWazuh. */
  stackOverview: () => api.get<{
    elasticsearch: {
      status: string
      hosts: string[]
      indices_count: number
      indices: Array<{ index: string; health: string; docs_count: number; store_size: string }>
    }
    kibana: { url: string; data_views: string[] }
    wazuh: {
      dashboard_url: string
      manager_api_url: string
      manager_api_user: string
      manager_ports: Record<string, number>
      indexer_url: string
      indexer_user: string
      archive_path: string
      archive_exists: boolean
      credentials_note: string
    }
  }>('/system/stack-overview'),

  /** تقرير السلامة الكامل — كل الاعتماديات وأزمنتها. */
  health: () => api.get<HealthResponse>('/system/health'),

  /** نبضة الحياة — سريعة، بلا اعتماديات خارجية. */
  liveness: () => api.get<LivenessResponse>('/system/health/live'),

  /** الجاهزية — للمُنسّقات، تُعيد استثناءً بحالة 503 عند عدم الجاهزية. */
  readiness: () => api.get<ReadinessResponse>('/system/health/ready'),

  /** إصدار الكود وإصدار عقد الحدث — منفصلان. */
  version: () => api.get<VersionResponse>('/system/version'),

  /** الإعدادات الفعّالة (الأسرار مُقنَّعة). */
  info: () => api.get<InfoResponse>('/system/info'),
}
