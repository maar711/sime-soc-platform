import { useMutation, useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'

import {
  openBlob,
  reportsApi,
  saveBlob,
  type Granularity,
  type ReportDefinition,
  type ReportFormat,
  type ReportType,
} from '../lib/reportsApi'

const FALLBACK_REPORTS: ReportDefinition[] = [
  {
    id: 'summary',
    title: 'التقرير الملخّص',
    short: 'ملخص',
    description: 'مؤشرات إجمالية وتوزيعات وأبرز الأحداث والتنبيهات.',
    formats: ['pdf', 'pptx', 'xlsx', 'json', 'csv'],
    granularities: ['day', 'week', 'month'],
    icon: '◈',
  },
  {
    id: 'detailed',
    title: 'التقرير التفصيلي المفهرس',
    short: 'تفصيلي',
    description: 'ملخص + تفصيل ساعي/يومي/أسبوعي/شهري + سجلات وتنبيهات كاملة.',
    formats: ['pdf', 'pptx', 'xlsx', 'json', 'csv'],
    granularities: ['hour', 'day', 'week', 'month'],
    icon: '▦',
  },
  {
    id: 'p2',
    title: 'مخرجات المنصة 2 — صيد التهديدات',
    short: 'P2',
    description: 'MITRE ATT&CK ومؤشرات التهديد بصيغة صيد التهديدات.',
    formats: ['pdf', 'pptx', 'xlsx', 'json', 'csv'],
    granularities: ['day', 'week', 'month'],
    icon: '◉',
  },
  {
    id: 'p3',
    title: 'مخرجات المنصة 3 — التحليل الجنائي',
    short: 'P3',
    description: 'الملفات والعمليات و Registry و DNS/HTTP والتسلسل الجنائي.',
    formats: ['pdf', 'pptx', 'xlsx', 'json', 'csv'],
    granularities: ['hour', 'day', 'week', 'month'],
    icon: '⌖',
  },
]

const PRESETS = [
  { id: '24h', label: 'آخر 24 ساعة', hours: 24 },
  { id: '7d', label: 'آخر 7 أيام', hours: 24 * 7 },
  { id: '30d', label: 'آخر 30 يوماً', hours: 24 * 30 },
]

const SOURCES: Array<{ id: string; label: string }> = [
  { id: 'windows', label: 'Windows' },
  { id: 'linux', label: 'Linux' },
  { id: 'network_device', label: 'Network' },
  { id: 'firewall', label: 'Firewall' },
  { id: 'web_server', label: 'Web' },
  { id: 'application', label: 'Application' },
  { id: 'dns', label: 'DNS' },
  { id: 'dhcp', label: 'DHCP' },
  { id: 'vpn', label: 'VPN' },
]

const FORMAT_LABELS: Record<string, string> = {
  pdf: 'PDF',
  pptx: 'PowerPoint',
  xlsx: 'Excel',
  json: 'JSON',
  csv: 'CSV',
  ndjson: 'NDJSON',
  zip: 'ZIP',
}

function toLocalInput(date: Date): string {
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000)
  return local.toISOString().slice(0, 16)
}

function toIso(value: string): string | null {
  const date = new Date(value)
  return Number.isFinite(date.getTime()) ? date.toISOString() : null
}

function dateStamp(): string {
  return new Date().toISOString().slice(0, 10)
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function formatNumber(value: number | undefined): string {
  return (value ?? 0).toLocaleString('ar')
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function formatDateTime(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  if (!Number.isFinite(date.getTime())) return value
  return date.toLocaleString('ar', { dateStyle: 'medium', timeStyle: 'short' })
}

export function ReportsPage() {
  const now = new Date()
  const [reportType, setReportType] = useState<ReportType>('detailed')
  const [outputFormat, setOutputFormat] = useState<ReportFormat>('pdf')
  const [granularity, setGranularity] = useState<Granularity>('day')
  const [preset, setPreset] = useState('30d')
  const [timeFrom, setTimeFrom] = useState(() =>
    toLocalInput(new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000))
  )
  const [timeTo, setTimeTo] = useState(() => toLocalInput(now))
  const [sources, setSources] = useState<string[]>([])
  const [busy, setBusy] = useState<string | null>(null)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')

  const catalogQuery = useQuery({
    queryKey: ['reports-catalog'],
    queryFn: reportsApi.catalog,
    staleTime: 5 * 60 * 1000,
  })

  const reportCards = useMemo(
    () =>
      (catalogQuery.data?.reports ?? FALLBACK_REPORTS).filter((report) =>
        ['summary', 'detailed', 'p2', 'p3'].includes(report.id)
      ),
    [catalogQuery.data]
  )

  const activeReport =
    reportCards.find((report) => report.id === reportType) ?? reportCards[0] ?? FALLBACK_REPORTS[1]
  const allowedFormats = activeReport.formats.length ? activeReport.formats : ['pdf']
  const effectiveFormat: ReportFormat = allowedFormats.includes(outputFormat)
    ? outputFormat
    : (allowedFormats[0] as ReportFormat)
  const allowedGranularities = activeReport.granularities.length
    ? activeReport.granularities
    : ['day']
  const effectiveGranularity: Granularity = allowedGranularities.includes(granularity)
    ? granularity
    : (allowedGranularities[0] as Granularity)

  const fromIso = toIso(timeFrom)
  const toIsoValue = toIso(timeTo)
  const rangeValid = Boolean(fromIso && toIsoValue && fromIso < toIsoValue)

  const summaryQuery = useQuery({
    queryKey: ['reports-summary', fromIso, toIsoValue, effectiveGranularity, sources.join(',')],
    queryFn: () =>
      reportsApi.summary({
        time_from: fromIso ?? undefined,
        time_to: toIsoValue ?? undefined,
        granularity: effectiveGranularity,
        top_n: 8,
        source_types: sources.length ? sources : undefined,
      }),
    enabled: rangeValid,
    staleTime: 60 * 1000,
  })

  const backupsQuery = useQuery({
    queryKey: ['reports-backups'],
    queryFn: reportsApi.savedBackups,
    staleTime: 30 * 1000,
  })

  const saveBackupMutation = useMutation({
    mutationFn: () =>
      reportsApi.saveBackup({
        time_from: fromIso ?? undefined,
        time_to: toIsoValue ?? undefined,
      }),
    onSuccess: (data) => {
      setError('')
      setMessage(
        `تم حفظ النسخة الاحتياطية: ${data.path} (${formatBytes(data.size_bytes)}) — ${formatNumber(data.event_count)} حدثاً و${formatNumber(data.alert_count)} تنبيهاً.`
      )
      void backupsQuery.refetch()
    },
    onError: (mutationError) => {
      setMessage('')
      setError(errorMessage(mutationError))
    },
  })

  function applyPreset(id: string) {
    const selected = PRESETS.find((item) => item.id === id)
    if (!selected) return
    setPreset(id)
    const end = new Date()
    setTimeTo(toLocalInput(end))
    setTimeFrom(toLocalInput(new Date(end.getTime() - selected.hours * 3600 * 1000)))
  }

  function toggleSource(source: string) {
    setSources((current) =>
      current.includes(source) ? current.filter((item) => item !== source) : [...current, source]
    )
  }

  async function openReport() {
    if (!rangeValid) {
      setError('حدد نطاقاً زمنياً صالحاً بحيث تكون البداية قبل النهاية.')
      return
    }
    setBusy('open')
    setError('')
    setMessage('')
    try {
      const blob = await reportsApi.open({
        report_type: reportType,
        granularity: effectiveGranularity,
        time_from: fromIso ?? undefined,
        time_to: toIsoValue ?? undefined,
        top_n: 10,
        detail_limit: 500,
        source_types: sources.length ? sources : undefined,
      })
      await openBlob(blob)
      setMessage(`تم فتح «${activeReport.title}» في نافذة معاينة جديدة.`)
    } catch (openError) {
      setError(errorMessage(openError))
    } finally {
      setBusy(null)
    }
  }

  async function downloadReport() {
    if (!rangeValid) {
      setError('حدد نطاقاً زمنياً صالحاً بحيث تكون البداية قبل النهاية.')
      return
    }
    setBusy('download')
    setError('')
    setMessage('')
    try {
      const blob = await reportsApi.download({
        report_type: reportType,
        format: effectiveFormat,
        granularity: effectiveGranularity,
        time_from: fromIso ?? undefined,
        time_to: toIsoValue ?? undefined,
        top_n: 10,
        detail_limit: 500,
        source_types: sources.length ? sources : undefined,
      })
      saveBlob(
        `sime-${reportType}-${effectiveGranularity}-${dateStamp()}.${effectiveFormat}`,
        blob
      )
      setMessage(
        `تم تجهيز «${activeReport.title}» بصيغة ${FORMAT_LABELS[effectiveFormat] ?? effectiveFormat}.`
      )
    } catch (downloadError) {
      setError(errorMessage(downloadError))
    } finally {
      setBusy(null)
    }
  }

  async function downloadBackup(format: 'zip' | 'ndjson') {
    setBusy(format)
    setError('')
    setMessage('')
    try {
      const blob = await reportsApi.backup({
        time_from: fromIso ?? undefined,
        time_to: toIsoValue ?? undefined,
        format,
      })
      saveBlob(`sime-backup-${dateStamp()}.${format}`, blob)
      setMessage(`تم تنزيل النسخة الاحتياطية بصيغة ${FORMAT_LABELS[format]}.`)
    } catch (backupError) {
      setError(errorMessage(backupError))
    } finally {
      setBusy(null)
    }
  }

  const analysis = summaryQuery.data?.analysis
  const maxSource = Math.max(1, ...(analysis?.by_source ?? []).map((item) => item.count))
  const maxSeverity = Math.max(1, ...(analysis?.by_severity ?? []).map((item) => item.count))
  const periods = (analysis?.periods ?? []).slice(-10).reverse()
  const unifiedFields = catalogQuery.data?.unified_record_form ?? []
  const formatOptions = allowedFormats.map(
    (format) => catalogQuery.data?.formats?.[format]?.label ?? FORMAT_LABELS[format] ?? format
  )
  const granularityOptions = allowedGranularities.map(
    (item) => catalogQuery.data?.granularities?.[item]?.label ?? item
  )

  return (
    <div className="page reports-page">
      <header className="page__header">
        <div>
          <div className="badge-kicker">مركز التقارير الموحّد — مخرجات جاهزة للمنصتين 2 و 3</div>
          <h2 className="page__title">التقارير المفهرسة والتصدير المتقدم</h2>
          <p className="page__subtitle">
            ملخص وتفصيل يومي وأسبوعي وساعي، من السجلات ومن مخرجات التسليم، بصيغ PDF و
            PowerPoint و Excel و JSON و CSV ونسخ احتياطية فورية.
          </p>
        </div>
        <div className="dashboard__controls">
          <span className="live-badge live-badge--on">
            <i className="live-badge__dot" /> محرّك التقارير جاهز
          </span>
        </div>
      </header>

      <section className="reports-hero">
        <div className="reports-hero__text">
          <span className="reports-hero__badge">SIME REPORTS ENGINE</span>
          <h3>نموذج سجل موحّد واحد — صيغ متعددة بلا فوضى</h3>
          <p>
            كل تقرير يقرأ من نفس الأحداث الموحّدة ومن نفس سجلات التسليم، ويخرج بفهرس
            ثابت: بطاقة، ملخص، توزيعات، تحليل زمني، سجلات، تنبيهات، ثم حالة المنصتين.
          </p>
        </div>
        <div className="reports-hero__stats">
          <div className="reports-stat">
            <span className="reports-stat__value">{formatNumber(analysis?.totals.events)}</span>
            <span className="reports-stat__label">حدثاً في النطاق</span>
          </div>
          <div className="reports-stat">
            <span className="reports-stat__value">{formatNumber(analysis?.totals.alerts)}</span>
            <span className="reports-stat__label">تنبيهاً</span>
          </div>
          <div className="reports-stat">
            <span className="reports-stat__value">{formatNumber(analysis?.totals.hosts)}</span>
            <span className="reports-stat__label">مضيفاً</span>
          </div>
          <div className="reports-stat">
            <span className="reports-stat__value">{formatNumber(analysis?.totals.source_ips)}</span>
            <span className="reports-stat__label">عنوان مصدر</span>
          </div>
        </div>
      </section>

      {error && <div className="notice notice--error">{error}</div>}
      {message && <div className="notice notice--success">{message}</div>}

      <div className="reports-layout">
        <section className="reports-panel">
          <div className="reports-panel__head">
            <div>
              <h3 className="reports-panel__title">1. اختر نوع التقرير</h3>
              <p className="muted-cell">كل نوع له فهرسه وصيغه ومستويات تفصيله.</p>
            </div>
            <span className="reports-tag">{reportCards.length} أنواع</span>
          </div>

          <div className="report-type-grid">
            {reportCards.map((report) => (
              <button
                key={report.id}
                type="button"
                className={`report-type-card ${reportType === report.id ? 'report-type-card--active' : ''}`}
                onClick={() => setReportType(report.id as ReportType)}
              >
                <span className="report-type-card__icon">{report.icon}</span>
                <span className="report-type-card__title">{report.short}</span>
                <span className="report-type-card__desc">{report.description}</span>
              </button>
            ))}
          </div>

          <div className="reports-field-row">
            <div>
              <h3 className="reports-panel__title">2. الصيغة</h3>
              <div className="chip-row">
                {allowedFormats.map((format) => (
                  <button
                    key={format}
                    type="button"
                    className={`chip ${effectiveFormat === format ? 'chip--active' : ''}`}
                    onClick={() => setOutputFormat(format as ReportFormat)}
                  >
                    {catalogQuery.data?.formats?.[format]?.label ?? FORMAT_LABELS[format] ?? format}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <h3 className="reports-panel__title">3. التفصيل الزمني</h3>
              <div className="chip-row">
                {allowedGranularities.map((item) => (
                  <button
                    key={item}
                    type="button"
                    className={`chip ${effectiveGranularity === item ? 'chip--active' : ''}`}
                    onClick={() => setGranularity(item as Granularity)}
                  >
                    {catalogQuery.data?.granularities?.[item]?.label ?? item}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="reports-panel__head" style={{ marginTop: '6px' }}>
            <div>
              <h3 className="reports-panel__title">4. النطاق الزمني</h3>
              <p className="muted-cell">نفس النطاق يُطبّق على الملخص والتفصيل والمخرجات.</p>
            </div>
            <span className="reports-tag">{granularityOptions.join(' · ')}</span>
          </div>

          <div className="chip-row" style={{ marginBottom: '12px' }}>
            {PRESETS.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`chip ${preset === item.id ? 'chip--active' : ''}`}
                onClick={() => applyPreset(item.id)}
              >
                {item.label}
              </button>
            ))}
            <span className={`chip ${preset === 'custom' ? 'chip--active' : ''}`}>مخصص</span>
          </div>

          <div className="reports-time-grid">
            <div className="form__field">
              <label className="form__label" htmlFor="report-from">
                من
              </label>
              <input
                id="report-from"
                type="datetime-local"
                className="input"
                value={timeFrom}
                onChange={(event) => {
                  setTimeFrom(event.target.value)
                  setPreset('custom')
                }}
              />
            </div>
            <div className="form__field">
              <label className="form__label" htmlFor="report-to">
                إلى
              </label>
              <input
                id="report-to"
                type="datetime-local"
                className="input"
                value={timeTo}
                onChange={(event) => {
                  setTimeTo(event.target.value)
                  setPreset('custom')
                }}
              />
            </div>
          </div>

          <div className="reports-field-row" style={{ marginTop: '12px' }}>
            <div>
              <h3 className="reports-panel__title">5. تصفية المصادر (اختياري)</h3>
              <div className="chip-row">
                {SOURCES.map((source) => (
                  <button
                    key={source.id}
                    type="button"
                    className={`chip ${sources.includes(source.id) ? 'chip--active' : ''}`}
                    onClick={() => toggleSource(source.id)}
                  >
                    {source.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="reports-actions" style={{ marginTop: '16px' }}>
            {effectiveFormat === 'pdf' && (
              <button
                type="button"
                className="button button--secondary"
                disabled={busy !== null || !rangeValid}
                onClick={() => void openReport()}
              >
                {busy === 'open' ? 'جارٍ فتح PDF…' : 'فتح PDF في المتصفح'}
              </button>
            )}
            <button
              type="button"
              className="button button--primary"
              disabled={busy !== null || !rangeValid}
              onClick={() => void downloadReport()}
            >
              {busy === 'download'
                ? 'جارٍ تجهيز التقرير…'
                : `تنزيل ${activeReport.title} (${FORMAT_LABELS[effectiveFormat] ?? effectiveFormat})`}
            </button>
            <button
              type="button"
              className="button button--secondary"
              disabled={summaryQuery.isFetching}
              onClick={() => void summaryQuery.refetch()}
            >
              {summaryQuery.isFetching ? 'جارٍ التحديث…' : 'تحديث المعاينة'}
            </button>
          </div>

          <p className="reports-note">
            الصيغ المتاحة لهذا النوع: {formatOptions.join(' · ')} — مستويات التفصيل:{' '}
            {granularityOptions.join(' · ')}. التقارير تُبنى من نفس نموذج السجل الموحّد
            {formatOptions.includes('PowerPoint') ? ' وتُخرج نفس الفهرس في PDF و PowerPoint.' : '.'}
          </p>
        </section>

        <aside className="reports-side">
          <section className="reports-panel">
            <div className="reports-panel__head">
              <h3 className="reports-panel__title">فهرس التقرير</h3>
              <span className="reports-tag">{summaryQuery.data?.index.length ?? 0} أقسام</span>
            </div>
            <div className="reports-index">
              {(summaryQuery.data?.index ?? []).map((item) => (
                <div key={item.no} className="reports-index__item">
                  <span className="reports-index__no">{item.no}</span>
                  <span>{item.title}</span>
                </div>
              ))}
              {!summaryQuery.data?.index.length && (
                <p className="muted-cell">سيظهر الفهرس بعد تحميل المعاينة.</p>
              )}
            </div>
            <div className="reports-note">
              آخر تحديث: {formatDateTime(summaryQuery.data?.generated_at)} — النطاق:{' '}
              {summaryQuery.data?.granularity.label ?? effectiveGranularity}
            </div>
          </section>

          <section className="reports-panel">
            <div className="reports-panel__head">
              <h3 className="reports-panel__title">النسخ الاحتياطية</h3>
              <span className="reports-tag">يمكنك التنزيل أو الحفظ على الخادم</span>
            </div>
            <div className="reports-actions">
              <button
                type="button"
                className="button button--primary"
                disabled={busy !== null || !rangeValid}
                onClick={() => void downloadBackup('zip')}
              >
                {busy === 'zip' ? 'جارٍ التجهيز…' : 'تنزيل ZIP شامل'}
              </button>
              <button
                type="button"
                className="button button--secondary"
                disabled={busy !== null || !rangeValid}
                onClick={() => void downloadBackup('ndjson')}
              >
                {busy === 'ndjson' ? 'جارٍ التجهيز…' : 'تنزيل NDJSON'}
              </button>
            </div>
            <button
              type="button"
              className="button button--secondary"
              style={{ width: '100%', marginTop: '10px' }}
              disabled={!rangeValid || saveBackupMutation.isPending}
              onClick={() => saveBackupMutation.mutate()}
            >
              {saveBackupMutation.isPending
                ? 'جارٍ الحفظ على الخادم…'
                : 'حفظ نسخة على الخادم (backups/)'}
            </button>

            <div className="reports-backup-list">
              {(backupsQuery.data ?? []).slice(0, 6).map((backup) => (
                <div key={backup.filename} className="reports-backup-item">
                  <div>
                    <strong>{backup.filename}</strong>
                    <span>{formatDateTime(backup.modified_at)}</span>
                  </div>
                  <span className="reports-tag">{formatBytes(backup.size_bytes)}</span>
                </div>
              ))}
              {!(backupsQuery.data ?? []).length && (
                <p className="muted-cell">لا توجد نسخ محفوظة على الخادم بعد.</p>
              )}
            </div>
          </section>
        </aside>
      </div>

      <div className="reports-layout reports-layout--preview">
        <section className="reports-panel">
          <div className="reports-panel__head">
            <div>
              <h3 className="reports-panel__title">معاينة التوزيع حسب المصدر</h3>
              <p className="muted-cell">من نفس الاستعلام الذي يبني التقرير النهائي.</p>
            </div>
            <span className="reports-tag">إجمالي الأحداث</span>
          </div>
          <div className="reports-bar-list">
            {(analysis?.by_source ?? []).map((item) => (
              <div key={item.key} className="reports-bar">
                <span className="reports-bar__label">{item.key}</span>
                <span className="reports-bar__track">
                  <span
                    className="reports-bar__fill"
                    style={{ width: `${Math.max(4, (item.count / maxSource) * 100)}%` }}
                  />
                </span>
                <span className="reports-bar__value">{formatNumber(item.count)}</span>
              </div>
            ))}
            {!analysis?.by_source.length && (
              <p className="muted-cell">لا توجد أحداث في النطاق المحدد.</p>
            )}
          </div>
        </section>

        <section className="reports-panel">
          <div className="reports-panel__head">
            <div>
              <h3 className="reports-panel__title">معاينة الخطورة والتحليل الزمني</h3>
              <p className="muted-cell">توزيع الخطورة وآخر الفترات المفهرسة.</p>
            </div>
            <span className="reports-tag">{summaryQuery.data?.granularity.label ?? 'يومي'}</span>
          </div>
          <div className="reports-bar-list">
            {(analysis?.by_severity ?? []).map((item) => (
              <div key={item.key} className="reports-bar">
                <span className="reports-bar__label">{item.key}</span>
                <span className="reports-bar__track">
                  <span
                    className="reports-bar__fill reports-bar__fill--severity"
                    style={{ width: `${Math.max(4, (item.count / maxSeverity) * 100)}%` }}
                  />
                </span>
                <span className="reports-bar__value">{formatNumber(item.count)}</span>
              </div>
            ))}
            {!analysis?.by_severity.length && (
              <p className="muted-cell">لا توجد بيانات خطورة في النطاق المحدد.</p>
            )}
          </div>
          <div className="table-scroll" style={{ marginTop: '12px' }}>
            <table className="table table--compact">
              <thead>
                <tr>
                  <th>الفترة</th>
                  <th>الأحداث</th>
                  <th>التنبيهات</th>
                  <th>أعلى مصدر</th>
                </tr>
              </thead>
              <tbody>
                {periods.map((period) => {
                  const topSource = Object.entries(period.by_source).sort((a, b) => b[1] - a[1])[0]
                  return (
                    <tr key={period.period}>
                      <td>{period.period}</td>
                      <td>{formatNumber(period.events)}</td>
                      <td>{formatNumber(period.alerts)}</td>
                      <td>{topSource ? `${topSource[0]} (${formatNumber(topSource[1])})` : '—'}</td>
                    </tr>
                  )
                })}
                {!periods.length && (
                  <tr>
                    <td colSpan={4}>لا توجد فترات لعرضها.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <section className="reports-panel">
        <div className="reports-panel__head">
          <div>
            <h3 className="reports-panel__title">نموذج السجل الموحّد — جاهز للآخرين</h3>
            <p className="muted-cell">
              هذه هي أسماء الحقول وترتيبها التي تخرج بها كل الصيغ؛ الحقول المطلوبة شرط في العقد.
            </p>
          </div>
          <span className="reports-tag">
            {unifiedFields.length ? `${unifiedFields.length} حقلاً` : 'يُحمّل من الكتالوج'}
          </span>
        </div>
        <div className="table-scroll">
          <table className="table table--compact">
            <thead>
              <tr>
                <th>الحقل</th>
                <th>الاسم</th>
                <th>النوع</th>
                <th>مطلوب</th>
                <th>الوصف</th>
              </tr>
            </thead>
            <tbody>
              {unifiedFields.map((field) => (
                <tr key={field.name}>
                  <td>{field.label}</td>
                  <td>
                    <code>{field.name}</code>
                  </td>
                  <td>{field.type}</td>
                  <td>{field.required ? 'نعم' : 'لا'}</td>
                  <td className="muted-cell">{field.description}</td>
                </tr>
              ))}
              {!unifiedFields.length && (
                <tr>
                  <td colSpan={5}>جارٍ تحميل مخطط السجل الموحّد…</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
