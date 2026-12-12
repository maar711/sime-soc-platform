/**
 * أنماط عقود API لمصادر السجلات — UC-03: Configure Log Source.
 *
 * مرآة لنماذج Pydantic في backend/app/modules/sources/schemas.py
 */

import type { ConnectivityTestDiagnostics, ConnectivityTestResult } from './system'

// Re-export for use in other modules
export type { ConnectivityTestDiagnostics, ConnectivityTestResult }

// ═══════════════════════════════════════════════════════════════════
// المفردات — مرآة لـ backend/app/core/constants.py
// ═══════════════════════════════════════════════════════════════════

export type SourceType =
  | 'windows'
  | 'linux'
  | 'network_device'
  | 'firewall'
  | 'web_server'
  | 'application'
  | 'dns'
  | 'dhcp'
  | 'vpn'
  | 'unknown'

export type CollectorType =
  | 'wazuh_agent'
  | 'syslog_ng'
  | 'filebeat'
  | 'winlogbeat'
  | 'api_push'
  | 'manual'

export type SourceProtocol = 'udp' | 'tcp' | 'tls'

export type SourceStatus =
  | 'unverified'
  | 'verified'
  | 'failed'
  | 'active'
  | 'disabled'

export type ConfigurationStatus = 'pending' | 'validated' | 'invalid'

export type CollectorHealth = 'active' | 'silent' | 'degraded' | 'offline' | 'unknown'

// ═══════════════════════════════════════════════════════════════════
// نماذج الطلب
// ═══════════════════════════════════════════════════════════════════

export interface LogSourceCreate {
  name: string
  asset_id: string
  source_type: SourceType | string
  collector_type: CollectorType | string
  protocol: SourceProtocol | string
  endpoint?: string | null
  port?: number | null
  environment?: string
  original_format?: string
  expected_interval_sec?: number | null
  tags?: string[]
  notes?: string | null
}

export interface LogSourceUpdate {
  name?: string | null
  source_type?: string | null
  collector_type?: string | null
  protocol?: string | null
  endpoint?: string | null
  port?: number | null
  environment?: string | null
  original_format?: string | null
  expected_interval_sec?: number | null
  tags?: string[] | null
  notes?: string | null
}

export interface LogSourceConnectivityTest {
  protocol: SourceProtocol | string
  endpoint?: string | null
  port?: number | null
  collector_type: CollectorType | string
}

export interface SourcePortProfile {
  port: number
  protocol: string
  collector_type: string
  service: string
  priority: number
}

export interface SourcePortProbe extends SourcePortProfile {
  success: boolean
  status: string
  latency_ms: number | null
  error_code: string | null
  error_message: string | null
}

export interface SourceDiscoveryResult {
  source_type: string
  endpoint: string
  success: boolean
  recommended_port: number | null
  recommended_protocol: string | null
  recommended_collector: string | null
  ports: SourcePortProbe[]
  tested_at: string
}

export interface QuickSourceCreate {
  name: string
  endpoint: string
  source_type: string
  environment?: string
  tags?: string[]
  notes?: string | null
}

// ═══════════════════════════════════════════════════════════════════
// نماذج الاستجابة
// ═══════════════════════════════════════════════════════════════════

export interface LogSource {
  id: string
  name: string
  source_type: string
  collector_type: string
  protocol: string
  endpoint: string | null
  port: number | null
  status: SourceStatus | string
  enabled: boolean
  asset_id: string | null
  configuration_status: ConfigurationStatus | string
  health_status: CollectorHealth | string
  last_seen: string | null
  last_event_at: string | null
  is_active: boolean
  tags: string[]
  created_at: string
  updated_at: string | null
}

export interface LogSourceDetail extends LogSource {
  last_connectivity_test: ConnectivityTestResult | null
  notes: string | null
  original_format: string | null
  expected_interval_sec: number | null
  environment: string | null
  collector_id: string | null
  external_key: string | null
  host: string | null
}

export interface LogSourceListResponse {
  items: LogSource[]
  total: number
  page: number
  page_size: number
  has_next: boolean
}

export interface Collector {
  id: string
  collector_id: string
  name: string
  type: string
  host: string | null
  version: string | null
  status: string
  expected_interval_sec: number
  last_heartbeat: string | null
  notes: string | null
  is_active: boolean
}

export interface CollectorListResponse {
  items: Collector[]
  total: number
}

// ═══════════════════════════════════════════════════════════════════
// معاملات الترقيم
// ═══════════════════════════════════════════════════════════════════

export interface SourceFilters {
  search?: string | null
  source_type?: string | null
  status?: string | null
  enabled?: boolean | null
  asset_id?: string | null
  collector_type?: string | null
}

// ═══════════════════════════════════════════════════════════════════
// تسميات العرض
// ═══════════════════════════════════════════════════════════════════

export const SOURCE_STATUS_LABELS: Record<string, string> = {
  unverified: 'لم يُختبر',
  verified: 'تم التحقق',
  failed: 'فشل الاختبار',
  active: 'نشط',
  disabled: 'معطَّل',
}

export const SOURCE_STATUS_CLASS: Record<string, string> = {
  unverified: 'status status--muted',
  verified: 'status status--ok',
  failed: 'status status--error',
  active: 'status status--ok',
  disabled: 'status status--muted',
}

export const COLLECTOR_TYPE_LABELS: Record<string, string> = {
  wazuh_agent: 'وكيل Wazuh',
  syslog_ng: 'Syslog-ng',
  filebeat: 'Filebeat',
  winlogbeat: 'Winlogbeat',
  api_push: 'دفع API',
  manual: 'يدوي',
}

export const PROTOCOL_LABELS: Record<string, string> = {
  udp: 'UDP',
  tcp: 'TCP',
  tls: 'TLS',
}

export const CONFIGURATION_STATUS_LABELS: Record<string, string> = {
  pending: 'قيد الانتظار',
  validated: 'مُحقق',
  invalid: 'غير صالح',
}

export const HEALTH_STATUS_LABELS: Record<string, string> = {
  active: 'نشط',
  silent: 'صامت',
  degraded: 'متراجع',
  offline: 'غير متصل',
  unknown: 'غير معروف',
}

export const SOURCE_TYPE_LABELS: Record<string, string> = {
  windows: 'Windows',
  linux: 'Linux',
  network_device: 'جهاز شبكة',
  firewall: 'جدار حماية',
  web_server: 'خادم ويب',
  application: 'تطبيق',
  dns: 'DNS',
  dhcp: 'DHCP',
  vpn: 'VPN',
  unknown: 'غير معروف',
}