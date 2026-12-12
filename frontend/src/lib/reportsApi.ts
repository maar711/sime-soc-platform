import { api } from './api'

export type ReportType = 'summary' | 'detailed' | 'p2' | 'p3'
export type ReportFormat = 'pdf' | 'pptx' | 'xlsx' | 'json' | 'csv'
export type Granularity = 'hour' | 'day' | 'week' | 'month'

export interface UnifiedField {
  name: string
  label: string
  type: string
  required: boolean
  description: string
}

export interface ReportDefinition {
  id: string
  title: string
  short: string
  description: string
  formats: string[]
  granularities: string[]
  icon: string
}

export interface ReportCatalog {
  schema: string
  reports: ReportDefinition[]
  formats: Record<string, { label: string; extension: string; media: string }>
  granularities: Record<string, { label: string; unit: string }>
  unified_record_form: UnifiedField[]
}

export interface ReportTotals {
  events: number
  alerts: number
  hosts: number
  source_ips: number
  rules: number
}

export interface ReportBucket {
  key: string
  count: number
}

export interface ReportPeriod {
  period: string
  events: number
  alerts: number
  by_source: Record<string, number>
  by_severity: Record<string, number>
}

export interface ReportAnalysis {
  totals: ReportTotals
  by_source: ReportBucket[]
  by_severity: ReportBucket[]
  by_category: ReportBucket[]
  by_quality: ReportBucket[]
  top_hosts: ReportBucket[]
  top_source_ips: ReportBucket[]
  top_rules: ReportBucket[]
  alerts_by_severity: ReportBucket[]
  alerts_by_status: ReportBucket[]
  periods: ReportPeriod[]
  handoff: Array<Record<string, unknown>>
}

export interface ReportIndexItem {
  no: number
  title: string
}

export interface SummaryReport {
  schema: string
  report_type: string
  title: string
  export_id: string
  generated_at: string
  time_range: { from: string; to: string; duration_hours: number }
  granularity: { id: string; label: string }
  index: ReportIndexItem[]
  analysis: ReportAnalysis
  records: Array<Record<string, unknown>>
  alerts: Array<Record<string, unknown>>
  record_form: UnifiedField[]
  truncated: { events: boolean; alerts: boolean }
}

export interface ReportQuery {
  report_type?: ReportType
  format?: ReportFormat
  granularity?: Granularity
  time_from?: string
  time_to?: string
  top_n?: number
  detail_limit?: number
  source_types?: string[]
  inline?: boolean
}

export interface BackupSaveResult {
  filename: string
  path: string
  size_bytes: number
  created_at: string
  event_count: number
  alert_count: number
  export_id: string | null
}

export interface SavedBackup {
  filename: string
  path: string
  size_bytes: number
  modified_at: string
}

type QueryValue = string | number | boolean | undefined | null | string[]

function withQuery(path: string, params: Record<string, QueryValue>): string {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue
    if (Array.isArray(value)) {
      value.forEach((item) => search.append(key, item))
    } else {
      search.set(key, String(value))
    }
  }
  const text = search.toString()
  return text ? `${path}?${text}` : path
}

export function saveBlob(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.rel = 'noopener'
  link.style.display = 'none'
  document.body.appendChild(link)
  link.click()
  // لا تُلغَ الـ Blob URL فوراً: بعض المتصفحات تبدأ التنزيل بعد أكثر من ثانية،
  // وإلغاؤه مبكراً ينتج ملفاً مبتوراً يظهر كـ «تعذر فتح هذا الملف».
  window.setTimeout(() => {
    link.remove()
    URL.revokeObjectURL(url)
  }, 60_000)
}

export async function openBlob(blob: Blob): Promise<void> {
  const url = URL.createObjectURL(blob)
  // لا نستخدم noopener في وسيط window.open: بعض المتصفحات تُرجع null عند
  // استخدامه، فيبدو الأمر كنافذة محجوبة ويُلغى الرابط فوراً — وهذا سبب
  // رسالة «تعذر فتح هذا الملف». نفتح النافذة ثم نفصل opener يدوياً.
  const preview = window.open(url, '_blank')
  if (!preview) {
    URL.revokeObjectURL(url)
    throw new Error('المتصفح منع فتح نافذة المعاينة — اسمح بالنوافذ المنبثقة أو نزّل الملف.')
  }
  try {
    preview.opener = null
  } catch {
    // بعض المتصفحات تمنع الوصول إلى opener بعد الفتح؛ الرابط يبقى صالحاً.
  }
  // نُبقي الرابط حياً طوال جلسة المعاينة؛ إلغاؤه مبكراً يجعل المتصفح
  // يبلّغ «تعذر فتح هذا الملف» عند الطباعة أو إعادة تحميل الصفحات.
  window.setTimeout(() => URL.revokeObjectURL(url), 30 * 60_000)
}

export const reportsApi = {
  catalog: (): Promise<ReportCatalog> => api.get<ReportCatalog>('/reports/catalog'),

  summary: (params: {
    time_from?: string
    time_to?: string
    top_n?: number
    granularity?: Granularity
    source_types?: string[]
  }): Promise<SummaryReport> =>
    api.get<SummaryReport>(
      withQuery('/reports/summary', {
        time_from: params.time_from,
        time_to: params.time_to,
        top_n: params.top_n,
        granularity: params.granularity,
        source_types: params.source_types,
      })
    ),

  download: (params: ReportQuery): Promise<Blob> =>
    api.download(
      withQuery('/reports/download', {
        report_type: params.report_type ?? 'detailed',
        format: params.format ?? 'pdf',
        granularity: params.granularity ?? 'day',
        time_from: params.time_from,
        time_to: params.time_to,
        top_n: params.top_n,
        detail_limit: params.detail_limit,
        source_types: params.source_types,
        inline: params.inline,
      })
    ),

  open: (params: ReportQuery): Promise<Blob> =>
    api.download(
      withQuery('/reports/download', {
        report_type: params.report_type ?? 'detailed',
        format: 'pdf',
        granularity: params.granularity ?? 'day',
        time_from: params.time_from,
        time_to: params.time_to,
        top_n: params.top_n,
        detail_limit: params.detail_limit,
        source_types: params.source_types,
        inline: true,
      })
    ),

  backup: (params: {
    time_from?: string
    time_to?: string
    format?: 'zip' | 'ndjson'
  }): Promise<Blob> =>
    api.download(
      withQuery('/reports/backup', {
        time_from: params.time_from,
        time_to: params.time_to,
        format: params.format ?? 'zip',
      })
    ),

  saveBackup: (params: { time_from?: string; time_to?: string }): Promise<BackupSaveResult> =>
    api.post<BackupSaveResult>(
      withQuery('/reports/backup/save', {
        time_from: params.time_from,
        time_to: params.time_to,
      })
    ),

  savedBackups: (): Promise<SavedBackup[]> => api.get<SavedBackup[]>('/reports/backups'),
}
