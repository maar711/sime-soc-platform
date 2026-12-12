import { useQuery } from '@tanstack/react-query'

import { systemApi } from '../lib/systemApi'
import { config } from '../lib/config'
import type { DependencyStatus, HealthResponse } from '../types/system'

/**
 * صفحة سلامة النظام — أول صفحة حقيقية في الواجهة.
 *
 * غرضها إثبات أن السلسلة كاملة تعمل: الواجهة ← الـ API ← PostgreSQL/Redis/
 * Elasticsearch. كل رقم معروض هنا مقيس فعلياً، لا مُحاكى.
 *
 * وهي أول تطبيق عملي لمتطلب "اللحظية": الاستعلام يُعاد تلقائياً كل
 * `config.pollIntervalMs` — وهو الأساس الذي ستُبنى عليه لوحة التحكم.
 */

const STATUS_LABELS: Record<DependencyStatus, string> = {
  ok: 'سليمة',
  degraded: 'متراجعة',
  unavailable: 'غير متاحة',
  not_configured: 'غير مُهيّأة',
}

const STATUS_CLASS: Record<DependencyStatus, string> = {
  ok: 'status status--ok',
  degraded: 'status status--degraded',
  unavailable: 'status status--down',
  not_configured: 'status status--muted',
}

/** أيقونات صغيرة للاعتماديات. */
const DEP_ICONS: Record<string, string> = {
  postgres: 'M9 3a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3h6a3 3 0 0 0 3-3V6a3 3 0 0 0-3-3zM7 6h10M9 9h6M9 12h6M9 15h4',
  redis: 'M12 3c4 0 7 1.5 7 3S16 9 12 9 5 7.5 5 6s3-3 7-3zM5 6c0 1.5 3 3 7 3s7-1.5 7-3M5 6v6c0 1.5 3 3 7 3s7-1.5 7-3V6M5 12v6c0 1.5 3 3 7 3s7-1.5 7-3v-6',
  elasticsearch: 'M4 6c4-2 12-2 16 0M4 10c4-2 12-2 16 0M4 14c4-2 12-2 16 0M4 18c4-2 12-2 16 0',
  'wazuh-manager': 'M12 3 4 6v5c0 5 3.4 8.5 8 10 4.6-1.5 8-5 8-10V6zM9 12l2 2 4-4',
  'syslog-ng': 'M4 6h16M4 12h10M4 18h16M17 10l3 2-3 2',
  filebeat: 'M5 4h14v16H5zM8 8h8M8 12h8M8 16h5',
  frontend: 'M3 5h18v14H3zM3 9h18M7 7h.01M10 7h.01',
  kibana: 'M4 4v16h16M8 16l3-4 3 2 5-7',
  'wazuh-dashboard': 'M3 4h18v16H3zM3 9h18M7 7h.01M10 7h.01',
  'wazuh-indexer': 'M12 3c4 0 7 1.5 7 3s-3 3-7 3-7-1.5-7-3 3-3 7-3zM5 6v12c0 1.5 3 3 7 3s7-1.5 7-3V6M5 12c0 1.5 3 3 7 3s7-1.5 7-3',
}

const DEPENDENCY_LABELS: Record<string, string> = {
  postgres: 'PostgreSQL',
  redis: 'Redis',
  elasticsearch: 'Elasticsearch',
  frontend: 'واجهة المستخدم',
  'wazuh-manager': 'مدير Wazuh',
  'syslog-ng': 'مستقبِل Syslog-ng',
  filebeat: 'شاحن Filebeat',
  kibana: 'Kibana',
  'wazuh-dashboard': 'لوحة Wazuh',
  'wazuh-indexer': 'فهرس Wazuh',
}

function formatUptime(seconds: number): string {
  const h = Math.floor(seconds / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  const s = Math.floor(seconds % 60)
  return h > 0 ? `${h} س ${m} د ${s} ث` : m > 0 ? `${m} د ${s} ث` : `${s} ث`
}

function DependencyCard({ name, status, required, latencyMs, detail }: {
  name: string
  status: DependencyStatus
  required: boolean
  latencyMs: number | null
  detail: string | null
}) {
  return (
    <article className="card">
      <header className="card__header">
        <h3 className="card__title">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d={DEP_ICONS[name.toLowerCase()] ?? DEP_ICONS.elasticsearch} />
          </svg>
          {DEPENDENCY_LABELS[name] ?? name}
        </h3>
        <span className={STATUS_CLASS[status]}>{STATUS_LABELS[status]}</span>
      </header>
      <p className="card__detail">{required ? 'مكوّن أساسي' : 'مكوّن اختياري'}</p>
      <dl className="card__stats">
        <div>
          <dt>زمن الاستجابة</dt>
          <dd className="mono-cell">{latencyMs === null ? '—' : `${latencyMs} ms`}</dd>
        </div>
      </dl>
      {detail && <p className="card__detail">{detail}</p>}
    </article>
  )
}

function HealthReport({ report }: { report: HealthResponse }) {
  return (
    <>
      <section className="summary">
        <div className="summary__item">
          <span className="summary__label">الحالة الإجمالية</span>
          <span className={STATUS_CLASS[report.status]}>{STATUS_LABELS[report.status]}</span>
        </div>
        <div className="summary__item">
          <span className="summary__label">الخدمة</span>
          <span className="summary__value">{report.service}</span>
        </div>
        <div className="summary__item">
          <span className="summary__label">الإصدار</span>
          <span className="summary__value">{report.version}</span>
        </div>
        <div className="summary__item">
          <span className="summary__label">البيئة</span>
          <span className="summary__value">{report.environment}</span>
        </div>
        <div className="summary__item">
          <span className="summary__label">مدة التشغيل</span>
          <span className="summary__value">{formatUptime(report.uptime_seconds)}</span>
        </div>
      </section>

      <h2 className="section-title">الاعتماديات</h2>
      <div className="card-grid">
        {report.dependencies.map((dep) => (
          <DependencyCard
            key={dep.name}
            name={dep.name}
            status={dep.status}
            required={dep.required}
            latencyMs={dep.latency_ms}
            detail={dep.detail}
          />
        ))}
      </div>

      <p className="timestamp">
        آخر تحديث: {new Date(report.timestamp).toLocaleString('ar')} — إعادة تلقائية كل{' '}
        {config.pollIntervalMs / 1000} ثانية
      </p>
    </>
  )
}

export function SystemHealthPage() {
  const { data, isPending, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['system', 'health'],
    queryFn: systemApi.health,
    refetchInterval: config.pollIntervalMs,
  })
  const lineageQuery = useQuery({
    queryKey: ['system', 'data-lineage'],
    queryFn: systemApi.dataLineage,
    staleTime: 60 * 1000,
  })

  return (
    <div className="page">
      <header className="page__header">
        <div>
          <h2 className="page__title">سلامة النظام</h2>
          <p className="page__subtitle">
            فحص خدمات المنصة: التخزين، واجهات النظام، والاستقبال والتحليل
          </p>
        </div>
        <button
          type="button"
          className="button"
          onClick={() => void refetch()}
          disabled={isFetching}
        >
          {isFetching ? 'جارٍ الفحص…' : 'فحص الآن'}
        </button>
      </header>

      {isPending && <p className="notice">جارٍ فحص الاعتماديات…</p>}

      {isError && (
        <div className="notice notice--error">
          <strong>تعذّر الاتصال بخدمة الـ API.</strong>
          <p>{error instanceof Error ? error.message : 'خطأ غير معروف'}</p>
          <p className="notice__hint">
            تأكد أن الـ API يعمل على <code>{config.apiBaseUrl}</code>
          </p>
        </div>
      )}

      {data && <HealthReport report={data} />}

      <section className="card" style={{ marginTop: '18px' }}>
        <div className="card__header">
          <h3 className="card__title">خط البيانات — الجداول التي تمر عليها الفهرسة والفك والتوحيد</h3>
          <span className="badge badge--info">
            {lineageQuery.data?.contract ?? 'normalized-event.v1'}
          </span>
        </div>
        {lineageQuery.isPending && <p className="muted-cell">جارٍ قراءة خريطة الجداول…</p>}
        {lineageQuery.isError && <p className="muted-cell">تعذر تحميل خريطة الجداول.</p>}
        {lineageQuery.data && (
          <>
            <p className="muted-cell">
              الجداول المرتبطة بعقد التسليم للمشروعين 2 و3: {lineageQuery.data.handoff_tables.map((table) => (
                <code key={table} style={{ marginInlineEnd: '6px' }}>{table}</code>
              ))}
            </p>
            <div className="table-scroll">
              <table className="table table--compact">
                <thead>
                  <tr>
                    <th>الجدول</th>
                    <th>المجال</th>
                    <th>الصفوف</th>
                    <th>الغرض</th>
                    <th>مرتبط بالتسليم</th>
                  </tr>
                </thead>
                <tbody>
                  {lineageQuery.data.tables.map((row) => (
                    <tr key={row.table}>
                      <td><code>{row.table}</code></td>
                      <td>{row.domain}</td>
                      <td className="mono-cell">{row.rows.toLocaleString('ar')}</td>
                      <td className="muted-cell">{row.purpose}</td>
                      <td>{row.handoff_relevant ? 'نعم' : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </div>
  )
}
