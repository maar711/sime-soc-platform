/**
 * أنواع عقود الـ API — مرآة لنماذج Pydantic في `backend/app/schemas/system.py`.
 *
 * ⚠️ لا تُحرَّر يدوياً بما يخالف الخادم. عند تغيّر نموذج في الخادم، يجب أن
 *    يتغيّر هذا الملف في نفس الالتزام (commit). المرحلة القادمة تستبدله
 *    بتوليد آلي من `/openapi.json` — عندها يصبح أي عدم توافق خطأ تصريف.
 */

// ═══════════════════════════════════════════════════════════════════
// المفردات المشتركة — مرآة لـ backend/app/core/constants.py
// ═══════════════════════════════════════════════════════════════════

export type DependencyStatus = 'ok' | 'degraded' | 'unavailable' | 'not_configured'

export type SeverityLabel = 'info' | 'low' | 'medium' | 'high' | 'critical'

export type SourceType =
  | 'windows'
  | 'linux'
  | 'network_device'
  | 'firewall'
  | 'web_server'
  | 'application'
  | 'unknown'

export type ValidationStatus = 'valid' | 'partial' | 'invalid'

export type AlertStatus =
  | 'new'
  | 'acknowledged'
  | 'in_progress'
  | 'closed'
  | 'false_positive'
  | 'suppressed'

// ═══════════════════════════════════════════════════════════════════
// نماذج النظام
// ═══════════════════════════════════════════════════════════════════

export interface DependencyHealth {
  name: string
  status: DependencyStatus
  required: boolean
  latency_ms: number | null
  detail: string | null
}

export interface HealthResponse {
  status: DependencyStatus
  service: string
  version: string
  environment: string
  timestamp: string
  uptime_seconds: number
  dependencies: DependencyHealth[]
}

export interface LivenessResponse {
  status: 'alive'
  service: string
  version: string
  timestamp: string
}

export interface ReadinessResponse {
  ready: boolean
  blocking: string[]
}

export interface VersionResponse {
  service_version: string
  event_schema_version: string
  api_version: string
}

export interface InfoResponse {
  service: string
  version: string
  environment: string
  debug: boolean
  started_at: string
  uptime_seconds: number
  config: Record<string, unknown>
}

// ═══════════════════════════════════════════════════════════════════
// شكل الخطأ الموحّد (RFC 9457)
// ═══════════════════════════════════════════════════════════════════

export interface ProblemDetail {
  type: string
  title: string
  status: number
  detail?: string
  instance?: string
  trace_id?: string
  errors?: Array<{ field: string; message: string; type: string }>
}

export interface ConnectivityTestResult {
  success: boolean
  latency_ms: number | null
  tested_at: string
  protocol: string
  endpoint: string | null
  port: number | null
  collector_type: string
  diagnostics: ConnectivityTestDiagnostics | null
}

export interface ConnectivityTestDiagnostics {
  error_code: string | null
  error_message: string | null
  connection_attempted: string | null
  port_reachable: boolean | null
  host_resolvable: boolean | null
  suggestion: string | null
}
