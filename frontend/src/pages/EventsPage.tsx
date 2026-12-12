/**
 * Event Explorer — Phase 16 / UC-05.
 */
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { eventsApi, type EventItem, type EventListResponse } from '../lib/eventsApi'
import { severityClass } from '../components/charts'

const SEVERITY_OPTIONS = ['', 'critical', 'high', 'medium', 'low', 'informational']
const OUTCOME_OPTIONS = ['', 'success', 'failure', 'error']

function EventRow({ event, onClick }: { event: EventItem; onClick: () => void }) {
  return (
    <tr>
      <td className="muted-cell">{event.timestamp ? new Date(event.timestamp).toLocaleString('ar') : '—'}</td>
      <td>{event.source}</td>
      <td>{event.hostname || '—'}</td>
      <td>{event.event_type}</td>
      <td>{event.action || '—'}</td>
      <td><span className={severityClass(event.severity)}>{event.severity || '—'}</span></td>
      <td>{event.outcome || '—'}</td>
      <td>{event.username || '—'}</td>
      <td className="mono-cell">{event.source_ip || '—'}</td>
      <td>
        <button type="button" className="link" onClick={onClick}>
          التفاصيل
        </button>
      </td>
    </tr>
  )
}

function EventDetailModal({ event, onClose }: { event: EventItem; onClose: () => void }) {
  const [showEmpty, setShowEmpty] = useState(false)
  const fields: Array<{ label: string; value: unknown; mono?: boolean }> = [
    { label: 'event_id', value: event.event_id, mono: true },
    { label: 'الوقت', value: event.timestamp ? new Date(event.timestamp).toLocaleString('ar') : '' },
    { label: 'المصدر', value: event.source },
    { label: 'النوع', value: event.event_type },
    { label: 'الفئة', value: event.event_category },
    { label: 'الحدث', value: event.action },
    { label: 'الخطورة', value: event.severity },
    { label: 'النتيجة', value: event.outcome },
    { label: 'المستخدم', value: event.username },
    { label: 'IP المصدر', value: event.source_ip, mono: true },
    { label: 'IP الوجهة', value: event.destination_ip, mono: true },
    { label: 'منفذ الوجهة', value: event.destination_port },
    { label: 'المضيف', value: event.hostname },
    { label: 'الأصل', value: event.asset_id, mono: true },
    { label: 'مصدر السجل', value: event.log_source_id, mono: true },
    { label: 'المحلل', value: event.parser },
    { label: 'حالة الجودة', value: event.quality_status },
    { label: 'الرسالة', value: event.message },
  ]
  const filled = fields.filter((field) => {
    const value = field.value
    return value !== null && value !== undefined && String(value).trim() !== '' && value !== '—'
  })
  const visible = showEmpty ? fields : filled
  const emptyCount = fields.length - filled.length

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: '800px' }}>
        <header className="modal__header">
          <h3>تفاصيل الحدث</h3>
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            {emptyCount > 0 && (
              <label className="muted-cell" style={{ fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <input type="checkbox" checked={showEmpty} onChange={(e) => setShowEmpty(e.target.checked)} />
                إظهار {emptyCount} حقلاً فارغاً
              </label>
            )}
            <button type="button" onClick={onClose} className="modal__close">✕</button>
          </div>
        </header>
        <dl className="card__stats">
          {visible.map((field) => (
            <div key={field.label}>
              <dt>{field.label}</dt>
              <dd className={field.mono ? 'mono-cell' : undefined}>
                {field.mono ? <code>{String(field.value)}</code> : String(field.value)}
              </dd>
            </div>
          ))}
        </dl>
        {event.raw_event && (
          <div style={{ padding: '16px 20px', borderTop: '1px solid var(--border)' }}>
            <h4 style={{ margin: '0 0 8px', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
              الحدث الخام (raw_event)
            </h4>
            <pre style={{
              background: 'var(--surface-2)',
              padding: '12px',
              borderRadius: '6px',
              fontSize: '0.75rem',
              overflow: 'auto',
              maxHeight: '300px',
              direction: 'ltr',
              textAlign: 'left',
            }}>
              {JSON.stringify(event.raw_event, null, 2)}
            </pre>
          </div>
        )}
        <div style={{ padding: '16px 20px' }}>
          <button type="button" className="button" onClick={onClose}>إغلاق</button>
        </div>
      </div>
    </div>
  )
}

export function EventsPage() {
  const [filters, setFilters] = useState({
    time_from: '',
    time_to: '',
    source: '',
    hostname: '',
    severity: '',
    event_type: '',
    action: '',
    outcome: '',
    username: '',
    source_ip: '',
    destination_ip: '',
    search: '',
  })
  const [page, setPage] = useState(1)
  const [pageSize] = useState(50)
  const [selectedEvent, setSelectedEvent] = useState<EventItem | null>(null)
  const [activeFilters, setActiveFilters] = useState(false)
  const [preset, setPreset] = useState('')

  const buildParams = () => {
    const p: Record<string, unknown> = { page, page_size: pageSize }
    if (filters.time_from) p.time_from = filters.time_from
    if (filters.time_to) p.time_to = filters.time_to
    if (filters.source) p.source = filters.source
    if (filters.hostname) p.hostname = filters.hostname
    if (filters.severity) p.severity = filters.severity
    if (filters.event_type) p.event_type = filters.event_type
    if (filters.action) p.action = filters.action
    if (filters.outcome) p.outcome = filters.outcome
    if (filters.username) p.username = filters.username
    if (filters.source_ip) p.source_ip = filters.source_ip
    if (filters.destination_ip) p.destination_ip = filters.destination_ip
    if (filters.search) p.search = filters.search
    return p as Parameters<typeof eventsApi.search>[0]
  }

  const { data, isPending, isError, error, refetch } = useQuery<EventListResponse, Error>({
    queryKey: ['events', page, filters],
    queryFn: () => eventsApi.search(buildParams()),
  })

  function updateFilter(key: keyof typeof filters, value: string) {
    setFilters((f) => ({ ...f, [key]: value }))
    setPage(1)
  }

  function clearFilters() {
    setFilters({ time_from: '', time_to: '', source: '', hostname: '', severity: '', event_type: '', action: '', outcome: '', username: '', source_ip: '', destination_ip: '', search: '' })
    setPreset('')
    setPage(1)
  }

  function applyPreset(hours: number, id: string) {
    const end = new Date()
    const start = new Date(end.getTime() - hours * 60 * 60 * 1000)
    const local = (date: Date) => new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
    setFilters((current) => ({ ...current, time_from: local(start), time_to: local(end) }))
    setPreset(id)
    setPage(1)
  }

  const activeCount = Object.entries(filters).filter(([, value]) => value !== '').length

  return (
    <div className="page">
      <header className="page__header">
        <div>
          <h2 className="page__title">استكشاف الأحداث</h2>
          <p className="page__subtitle">البحث المتقدم في الأحداث المفهرسة — UC-05</p>
        </div>
        <button type="button" className="button button--secondary" onClick={() => setActiveFilters(!activeFilters)}>
          {activeFilters ? 'إخفاء الفلاتر' : 'إظهار الفلاتر'}
        </button>
      </header>

      {/* Filters */}
      {activeFilters && (
        <div className="filters" style={{ marginBottom: '1rem', background: 'var(--surface)', padding: '12px', borderRadius: '8px' }}>
          <div className="chip-row" style={{ gridColumn: '1 / -1' }}>
            {[
              { id: '15m', label: 'آخر 15 دقيقة', hours: 0.25 },
              { id: '1h', label: 'آخر ساعة', hours: 1 },
              { id: '6h', label: 'آخر 6 ساعات', hours: 6 },
              { id: '24h', label: 'آخر 24 ساعة', hours: 24 },
              { id: '7d', label: 'آخر 7 أيام', hours: 168 },
              { id: '30d', label: 'آخر 30 يوماً', hours: 720 },
            ].map((item) => (
              <button
                key={item.id}
                type="button"
                className={`chip ${preset === item.id ? 'chip--active' : ''}`}
                onClick={() => applyPreset(item.hours, item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '8px' }}>
            <div className="form__field">
              <label className="form__label">من الوقت</label>
              <input type="datetime-local" className="input" value={filters.time_from} onChange={(e) => updateFilter('time_from', e.target.value)} />
            </div>
            <div className="form__field">
              <label className="form__label">إلى الوقت</label>
              <input type="datetime-local" className="input" value={filters.time_to} onChange={(e) => updateFilter('time_to', e.target.value)} />
            </div>
            <div className="form__field">
              <label className="form__label">المصدر</label>
              <input
                type="text"
                className="input"
                list="event-source-options"
                placeholder="اكتب أو اختر المصدر"
                value={filters.source}
                onChange={(e) => updateFilter('source', e.target.value)}
              />
              <datalist id="event-source-options">
                <option value="windows" />
                <option value="linux" />
                <option value="network_device" />
                <option value="firewall" />
                <option value="web_server" />
                <option value="application" />
                <option value="dns" />
                <option value="dhcp" />
                <option value="vpn" />
              </datalist>
            </div>
            <div className="form__field">
              <label className="form__label">المضيف</label>
              <input type="text" className="input" placeholder="hostname" value={filters.hostname} onChange={(e) => updateFilter('hostname', e.target.value)} />
            </div>
            <div className="form__field">
              <label className="form__label">الخطورة</label>
              <select className="select" value={filters.severity} onChange={(e) => updateFilter('severity', e.target.value)}>
                {SEVERITY_OPTIONS.map((s) => <option key={s} value={s}>{s || 'الكل'}</option>)}
              </select>
            </div>
            <div className="form__field">
              <label className="form__label">نوع الحدث</label>
              <input type="text" className="input" placeholder="event type" value={filters.event_type} onChange={(e) => updateFilter('event_type', e.target.value)} />
            </div>
            <div className="form__field">
              <label className="form__label">الفعل</label>
              <input type="text" className="input" placeholder="action" value={filters.action} onChange={(e) => updateFilter('action', e.target.value)} />
            </div>
            <div className="form__field">
              <label className="form__label">النتيجة</label>
              <select className="select" value={filters.outcome} onChange={(e) => updateFilter('outcome', e.target.value)}>
                {OUTCOME_OPTIONS.map((o) => <option key={o} value={o}>{o || 'الكل'}</option>)}
              </select>
            </div>
            <div className="form__field">
              <label className="form__label">المستخدم</label>
              <input type="text" className="input" placeholder="username" value={filters.username} onChange={(e) => updateFilter('username', e.target.value)} />
            </div>
            <div className="form__field">
              <label className="form__label">IP المصدر</label>
              <input type="text" className="input" placeholder="x.x.x.x" value={filters.source_ip} onChange={(e) => updateFilter('source_ip', e.target.value)} />
            </div>
            <div className="form__field">
              <label className="form__label">IP الوجهة</label>
              <input type="text" className="input" placeholder="x.x.x.x" value={filters.destination_ip} onChange={(e) => updateFilter('destination_ip', e.target.value)} />
            </div>
          </div>
          <div className="form__field" style={{ marginTop: '8px' }}>
            <label className="form__label">بحث نصي</label>
            <input type="search" className="input input--search" placeholder="بحث في الرسالة…" value={filters.search} onChange={(e) => updateFilter('search', e.target.value)} />
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', marginTop: '8px' }}>
            <button type="button" className="button button--primary" onClick={() => refetch()}>🔍 بحث</button>
            <button type="button" className="button" onClick={clearFilters}>مسح</button>
          </div>
        </div>
      )}

      <div className="filter-summary">
        <span>{activeCount ? `${activeCount} فلتر نشط` : 'لا توجد فلاتر نشطة'}</span>
        <div style={{ display: 'flex', gap: '8px' }}>
          {activeCount > 0 && (
            <button type="button" className="button button--small" onClick={clearFilters}>
              مسح الكل
            </button>
          )}
          <button type="button" className="button button--small button--secondary" onClick={() => setActiveFilters((value) => !value)}>
            {activeFilters ? 'إخفاء الفلاتر' : 'إظهار الفلاتر'}
          </button>
        </div>
      </div>

      {/* Results */}
      {isPending && <p className="notice">جارٍ البحث…</p>}
      {isError && <div className="notice notice--error"><p>{String(error)}</p></div>}

      {data && data.items.length === 0 && (
        <div className="notice notice--muted">
          <p>لا توجد أحداث تطابق البحث. جرّب تغيير الفلاتر أو توسيع النطاق الزمني.</p>
        </div>
      )}

      {data && data.items.length > 0 && (
        <>
          <p style={{ marginBottom: '0.5rem', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
            {data.total} حدث — صفحة {page} من {Math.ceil(data.total / pageSize)}
          </p>
          <div className="table-scroll">
<table className="table" style={{ width: '100%' }}>
            <thead>
              <tr>
                <th>الوقت</th><th>المصدر</th><th>المضيف</th><th>النوع</th><th>الفعل</th>
                <th>الخطورة</th><th>النتيجة</th><th>المستخدم</th><th>IP المصدر</th><th></th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((e) => (
                <EventRow key={e.event_id} event={e} onClick={() => setSelectedEvent(e)} />
              ))}
            </tbody>
          </table>
</div>

          {/* Pagination */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '1rem' }}>
            <span style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>
              عرض {data.items.length} من {data.total}
            </span>
            <div style={{ display: 'flex', gap: '0.5rem' }}>
              <button type="button" className="button" onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page === 1}>السابق</button>
              <span style={{ padding: '8px 12px', color: 'var(--text)' }}>صفحة {page}</span>
              <button type="button" className="button" onClick={() => setPage((p) => p + 1)} disabled={!data.has_next}>التالي</button>
            </div>
          </div>
        </>
      )}

      {selectedEvent && (
        <EventDetailModal event={selectedEvent} onClose={() => setSelectedEvent(null)} />
      )}
    </div>
  )
}