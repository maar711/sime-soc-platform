import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { FC } from 'react'
import { useState } from 'react'

import { assetsApi } from '../lib/assetsApi'
import { sourcesApi } from '../lib/sourcesApi'
import type {
  CollectorListResponse,
  LogSource,
  LogSourceDetail,
  LogSourceCreate,
  LogSourceListResponse,
  ConnectivityTestResult,
  QuickSourceCreate,
  SourceDiscoveryResult,
} from '../types/sources'
import {
  SOURCE_STATUS_LABELS,
  SOURCE_STATUS_CLASS,
  COLLECTOR_TYPE_LABELS,
  PROTOCOL_LABELS,
  HEALTH_STATUS_LABELS,
  CONFIGURATION_STATUS_LABELS,
  SOURCE_TYPE_LABELS,
} from '../types/sources'

// ─── الحالة المحلية ───────────────────────────────────────────────────────────
interface SourceFormState {
  name: string
  asset_id: string
  source_type: string
  collector_type: string
  protocol: string
  endpoint: string
  port: string
  environment: string
  original_format: string
  expected_interval_sec: string
  tags: string
  notes: string
}

const DEFAULT_FORM: SourceFormState = {
  name: '',
  asset_id: '',
  source_type: 'web_server',
  collector_type: 'syslog_ng',
  protocol: 'udp',
  endpoint: '',
  port: '',
  environment: 'production',
  original_format: 'json',
  expected_interval_sec: '',
  tags: '',
  notes: '',
}

// ─── مكوّنات العرض ─────────────────────────────────────────────────────────
const StatusBadge: FC<{ status: string }> = ({ status }) => (
  <span className={SOURCE_STATUS_CLASS[status] ?? 'status status--muted'}>
    {SOURCE_STATUS_LABELS[status] ?? status}
  </span>
)

const TestResultBanner: FC<{
  result: ConnectivityTestResult
  onDismiss: () => void
}> = ({ result, onDismiss }) => (
  <div
    className={`notice ${result.success ? 'notice--success' : 'notice--error'}`}
    style={{ marginBottom: '1rem' }}
  >
    <strong>
      {result.success
        ? '✅ نجح اختبار الاتصال'
        : '❌ فشل اختبار الاتصال'}
    </strong>
    {result.latency_ms !== null && (
      <span style={{ marginRight: '1rem' }}>
        زمن الاستجابة: {result.latency_ms.toFixed(1)} ms
      </span>
    )}
    {result.endpoint && result.port !== null && (
      <span style={{ marginRight: '1rem' }}>
        المنفذ المُختبَر: {result.endpoint}:{result.port}/{result.protocol.toUpperCase()}
      </span>
    )}
    {result.diagnostics && !result.success && (
      <div style={{ marginTop: '0.5rem', fontSize: '0.9em' }}>
        {result.diagnostics.error_message && (
          <p>{result.diagnostics.error_message}</p>
        )}
        {result.diagnostics.suggestion && (
          <p className="notice__hint">💡 {result.diagnostics.suggestion}</p>
        )}
      </div>
    )}
    <button
      type="button"
      onClick={onDismiss}
      style={{ position: 'absolute', top: '0.5rem', left: '0.5rem' }}
    >
      ✕
    </button>
  </div>
)

// ─── الصفحة الرئيسية ────────────────────────────────────────────────────────
export function SourcesPage() {
  const queryClient = useQueryClient()

  // ─── الحالة ─────────────────────────────────────────────────────────────
  const [filters, setFilters] = useState({
    search: '',
    source_type: '',
    status: '',
    collector_type: '',
    enabled: undefined as boolean | undefined,
  })
  const [page, setPage] = useState(1)
  const [pageSize] = useState(20)

  const [showCreateModal, setShowCreateModal] = useState(false)
  const [editingSource, setEditingSource] = useState<LogSource | null>(null)
  const [viewingSource, setViewingSource] = useState<LogSourceDetail | null>(null)
  const [testResult, setTestResult] = useState<ConnectivityTestResult | null>(null)
  const [form, setForm] = useState<SourceFormState>(DEFAULT_FORM)
  const [testingConnectivity, setTestingConnectivity] = useState(false)
  const [quickMode, setQuickMode] = useState(false)
  const [discovery, setDiscovery] = useState<SourceDiscoveryResult | null>(null)

  // ─── الاستعلامات ───────────────────────────────────────────────────────
  const queryParams = {
    ...filters,
    page,
    page_size: pageSize,
    enabled: filters.enabled,
  }

  const { data, isPending, isError, error, refetch } = useQuery<
    LogSourceListResponse,
    Error
  >({
    queryKey: ['sources', queryParams],
    queryFn: () => sourcesApi.list(queryParams),
  })

  const assetsQuery = useQuery({
    queryKey: ['assets', 'list'],
    queryFn: () => assetsApi.list({ page_size: 200 }),
  })

  const profilesQuery = useQuery({
    queryKey: ['source-port-profiles'],
    queryFn: () => sourcesApi.portProfiles(),
    staleTime: 5 * 60 * 1000,
  })

  const collectorsQuery = useQuery<CollectorListResponse, Error>({
    queryKey: ['sources', 'collectors'],
    queryFn: () => sourcesApi.collectors(),
    refetchInterval: 30_000,
  })

  const detailQuery = useQuery<LogSourceDetail, Error>({
    queryKey: ['sources', viewingSource?.id],
    queryFn: () => sourcesApi.get(viewingSource!.id),
    enabled: !!viewingSource,
  })

  // ─── الطفرات ──────────────────────────────────────────────────────────
  const createMutation = useMutation({
    mutationFn: (payload: LogSourceCreate) => sourcesApi.create(payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sources'] })
      setShowCreateModal(false)
      setForm(DEFAULT_FORM)
    },
  })

  const updateMutation = useMutation({
    mutationFn: ({
      id,
      payload,
    }: {
      id: string
      payload: Parameters<typeof sourcesApi.update>[1]
    }) => sourcesApi.update(id, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sources'] })
      setEditingSource(null)
      setForm(DEFAULT_FORM)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => sourcesApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sources'] })
      setViewingSource(null)
    },
  })

  const enableMutation = useMutation({
    mutationFn: (id: string) => sourcesApi.enable(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['sources'] }),
  })

  const disableMutation = useMutation({
    mutationFn: (id: string) => sourcesApi.disable(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['sources'] }),
  })

  const testConnectivityMutation = useMutation({
    mutationFn: (id: string) => sourcesApi.testConnectivity(id),
    onSuccess: (result) => {
      setTestResult(result)
      queryClient.invalidateQueries({ queryKey: ['sources'] })
    },
    onSettled: () => setTestingConnectivity(false),
  })

  const testProposedMutation = useMutation({
    mutationFn: (payload: Parameters<typeof sourcesApi.testConnectivityProposed>[0]) =>
      sourcesApi.testConnectivityProposed(payload),
    onSuccess: (result) => {
      setTestResult(result)
      const testedPort = result.port
      if (form.port === '' && testedPort !== null) {
        setForm((current) => ({ ...current, port: testedPort.toString() }))
      }
    },
    onSettled: () => setTestingConnectivity(false),
  })

  const discoveryMutation = useMutation({
    mutationFn: (payload: { source_type: string; endpoint: string }) =>
      sourcesApi.discover(payload),
    onSuccess: (result) => {
      setDiscovery(result)
      if (result.recommended_port !== null) {
        setForm((current) => ({
          ...current,
          port: String(result.recommended_port),
          protocol: result.recommended_protocol ?? current.protocol,
          collector_type: result.recommended_collector ?? current.collector_type,
        }))
      }
    },
  })

  const quickCreateMutation = useMutation({
    mutationFn: (payload: QuickSourceCreate) => sourcesApi.quickCreate(payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sources'] })
      queryClient.invalidateQueries({ queryKey: ['assets'] })
      setShowCreateModal(false)
      setForm(DEFAULT_FORM)
      setDiscovery(null)
    },
  })

  // ─── المعالجات ─────────────────────────────────────────────────────────
  function openCreate() {
    setForm(DEFAULT_FORM)
    setEditingSource(null)
    setTestResult(null)
    setDiscovery(null)
    setQuickMode(false)
    setShowCreateModal(true)
  }

  function openEdit(source: LogSource) {
    setEditingSource(source)
    setForm({
      name: source.name,
      asset_id: source.asset_id ?? '',
      source_type: source.source_type,
      collector_type: source.collector_type,
      protocol: source.protocol,
      endpoint: source.endpoint ?? '',
      port: source.port?.toString() ?? '',
      environment: 'production',
      original_format: 'json',
      expected_interval_sec: '',
      tags: '',
      notes: '',
    })
    setTestResult(null)
    setShowCreateModal(true)
  }

  function handleFormChange(field: keyof SourceFormState, value: string) {
    setForm((prev) => ({ ...prev, [field]: value }))
  }

  function handleSourceTypeChange(value: string) {
    const profile = profilesQuery.data?.profiles?.[value]?.[0]
    setForm((prev) => ({
      ...prev,
      source_type: value,
      ...(profile
        ? {
            port: String(profile.port),
            protocol: profile.protocol,
            collector_type: profile.collector_type,
          }
        : {}),
    }))
    setDiscovery(null)
  }

  function handleDiscover() {
    if (!form.endpoint) return
    discoveryMutation.mutate({
      source_type: form.source_type,
      endpoint: form.endpoint,
    })
  }

  function buildCreatePayload(): LogSourceCreate {
    return {
      name: form.name,
      asset_id: form.asset_id,
      source_type: form.source_type,
      collector_type: form.collector_type,
      protocol: form.protocol,
      endpoint: form.endpoint || undefined,
      port: form.port ? parseInt(form.port, 10) : undefined,
      environment: form.environment,
      original_format: form.original_format,
      expected_interval_sec: form.expected_interval_sec
        ? parseInt(form.expected_interval_sec, 10)
        : undefined,
      tags: form.tags ? form.tags.split(',').map((t) => t.trim()) : [],
      notes: form.notes || undefined,
    }
  }

  function handleCreateSubmit() {
    if (quickMode && !editingSource) {
      quickCreateMutation.mutate({
        name: form.name,
        endpoint: form.endpoint,
        source_type: form.source_type,
        environment: form.environment,
        tags: form.tags ? form.tags.split(',').map((t) => t.trim()).filter(Boolean) : [],
        notes: form.notes || undefined,
      })
      return
    }
    const payload = buildCreatePayload()
    if (editingSource) {
      updateMutation.mutate({ id: editingSource.id, payload })
    } else {
      createMutation.mutate(payload)
    }
  }

  function handleTestProposed() {
    setTestingConnectivity(true)
    testProposedMutation.mutate({
      protocol: form.protocol,
      endpoint: form.endpoint || undefined,
      port: form.port ? parseInt(form.port, 10) : undefined,
      collector_type: form.collector_type,
    })
  }

  function handleTestExisting(source: LogSource) {
    setTestingConnectivity(true)
    testConnectivityMutation.mutate(source.id)
  }

  const activeProfiles = profilesQuery.data?.profiles?.[form.source_type] ?? []

  return (
    <div className="page">
      <header className="page__header">
        <div>
          <h2 className="page__title">مصادر السجلات</h2>
          <p className="page__subtitle">إدارة مصادر جمع السجلات وربطها بالأصول — UC-03</p>
        </div>
        <button type="button" className="button button--primary" onClick={openCreate}>
          + إضافة مصدر
        </button>
      </header>

      {collectorsQuery.data && collectorsQuery.data.items.length > 0 && (
        <section className="card" style={{ marginBottom: '1rem' }}>
          <div className="card__header">
            <span className="card__title">المُجمِّعون والشبكة المكتشفة</span>
            <span className="card__meta">
              {collectorsQuery.data.total} وكيل — يحدّث كل 30 ثانية
            </span>
          </div>
          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr>
                  <th>الوكيل</th>
                  <th>المضيف</th>
                  <th>الحالة</th>
                  <th>آخر نبضة</th>
                  <th>الشبكة / النطاق</th>
                </tr>
              </thead>
              <tbody>
                {collectorsQuery.data.items.map((collector) => (
                  <tr key={collector.id}>
                    <td>{collector.name}</td>
                    <td className="mono-cell">{collector.host ?? '—'}</td>
                    <td>
                      <span
                        className={
                          collector.status === 'active'
                            ? 'status status--ok'
                            : 'status status--muted'
                        }
                      >
                        {HEALTH_STATUS_LABELS[collector.status] ?? collector.status}
                      </span>
                    </td>
                    <td>
                      {collector.last_heartbeat
                        ? new Date(collector.last_heartbeat).toLocaleString('ar')
                        : '—'}
                    </td>
                    <td>{collector.notes ?? 'لم يرسل معلومات الشبكة بعد'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* ─── فلاتر البحث ─── */}
      <div className="filters" style={{ marginBottom: '1rem' }}>
        <input
          type="search"
          placeholder="بحث بالاسم أو endpoint…"
          value={filters.search}
          onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value }))}
          className="input input--search"
        />
        <select
          value={filters.source_type}
          onChange={(e) => setFilters((f) => ({ ...f, source_type: e.target.value }))}
          className="select"
        >
          <option value="">كل الأنواع</option>
          <option value="windows">Windows</option>
          <option value="linux">Linux</option>
          <option value="network_device">جهاز شبكة</option>
          <option value="firewall">جدار حماية</option>
          <option value="web_server">خادم ويب</option>
          <option value="application">تطبيق</option>
          <option value="dns">DNS</option>
          <option value="dhcp">DHCP</option>
          <option value="vpn">VPN</option>
          <option value="unknown">غير معروف</option>
        </select>

        <select
          value={filters.status}
          onChange={(e) => setFilters((f) => ({ ...f, status: e.target.value }))}
          className="select"
        >
          <option value="">كل الحالات</option>
          <option value="unverified">لم يُختبر</option>
          <option value="verified">تم التحقق</option>
          <option value="failed">فشل الاختبار</option>
          <option value="active">نشط</option>
          <option value="disabled">معطَّل</option>
        </select>

        <select
          value={filters.collector_type}
          onChange={(e) => setFilters((f) => ({ ...f, collector_type: e.target.value }))}
          className="select"
        >
          <option value="">كل المُجمِّعات</option>
          <option value="wazuh_agent">وكيل Wazuh</option>
          <option value="syslog_ng">Syslog-ng</option>
          <option value="filebeat">Filebeat</option>
          <option value="winlogbeat">Winlogbeat</option>
        </select>

        <select
          value={
            filters.enabled === undefined
              ? ''
              : filters.enabled
                ? 'true'
                : 'false'
          }
          onChange={(e) =>
            setFilters((f) => ({
              ...f,
              enabled: e.target.value === '' ? undefined : e.target.value === 'true',
            }))
          }
          className="select"
        >
          <option value="">الكل</option>
          <option value="true">مفعَّل</option>
          <option value="false">معطَّل</option>
        </select>
      </div>

      {/* ─── حالة التحميل/الخطأ ─── */}
      {isPending && <p className="notice">جارٍ تحميل مصادر السجلات…</p>}
      {isError && (
        <div className="notice notice--error">
          <strong>خطأ في التحميل</strong>
          <p>{error.message}</p>
        </div>
      )}

      {/* ─── الجدول ─── */}
      {data && data.items.length === 0 && (
        <div className="notice notice--muted">
          <p>لا توجد مصادر سجلات. اضغط &quot;إضافة مصدر&quot; للبدء.</p>
        </div>
      )}

      {data && data.items.length > 0 && (
        <>
          <div className="table-scroll">
<table className="table" style={{ width: '100%' }}>
            <thead>
              <tr>
                <th>الاسم</th>
                <th>النوع</th>
                <th>المُجمِّع</th>
                <th>البروتوكول</th>
                <th>endpoint</th>
                <th>المنفذ</th>
                <th>الحالة</th>
                <th>الصحة</th>
                <th>مفعَّل</th>
                <th>إجراءات</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((source) => (
                <tr key={source.id}>
                  <td>
                    <button
                      type="button"
                      className="link"
                      onClick={() => setViewingSource(source as LogSourceDetail)}
                    >
                      {source.name}
                    </button>
                  </td>
                  <td>{SOURCE_TYPE_LABELS[source.source_type] ?? source.source_type}</td>
                  <td>{COLLECTOR_TYPE_LABELS[source.collector_type] ?? source.collector_type}</td>
                  <td>{PROTOCOL_LABELS[source.protocol] ?? source.protocol}</td>
                  <td>{source.endpoint ?? '—'}</td>
                  <td>{source.port ?? '—'}</td>
                  <td>
                    <StatusBadge status={source.status} />
                  </td>
                  <td>
                    {HEALTH_STATUS_LABELS[source.health_status] ?? source.health_status}
                  </td>
                  <td>{source.enabled ? '✅' : '❌'}</td>
                  <td>
                    <div style={{ display: 'flex', gap: '0.25rem' }}>
                      <button
                        type="button"
                        className="button button--small"
                        onClick={() => openEdit(source)}
                        title="تعديل"
                      >
                        ✏️
                      </button>
                      <button
                        type="button"
                        className="button button--small"
                        onClick={() => handleTestExisting(source)}
                        disabled={testingConnectivity}
                        title="اختبار الاتصال"
                      >
                        🔍
                      </button>
                      {source.enabled ? (
                        <button
                          type="button"
                          className="button button--small"
                          onClick={() => disableMutation.mutate(source.id)}
                          disabled={disableMutation.isPending}
                          title="تعطيل"
                        >
                          ⏸
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="button button--small"
                          onClick={() => enableMutation.mutate(source.id)}
                          disabled={enableMutation.isPending}
                          title="تفعيل"
                        >
                          ▶
                        </button>
                      )}
                      <button
                        type="button"
                        className="button button--small"
                        onClick={() => deleteMutation.mutate(source.id)}
                        disabled={deleteMutation.isPending}
                        title="حذف"
                      >
                        🗑
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
</div>

          {/* ─── الترقيم ─── */}
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginTop: '1rem',
            }}
          >
            <span>
              عرض {data.items.length} من {data.total} — صفحة {page}
            </span>
            <div style={{ display: 'flex', gap: '0.5rem' }}>
              <button
                type="button"
                className="button"
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page === 1}
              >
                السابق
              </button>
              <button
                type="button"
                className="button"
                onClick={() => setPage((p) => p + 1)}
                disabled={!data.has_next}
              >
                التالي
              </button>
            </div>
          </div>
        </>
      )}

      {/* ─── نافذة الإنشاء/التعديل ─── */}
      {showCreateModal && (
        <div className="modal-overlay" onClick={() => setShowCreateModal(false)}>
          <div
            className="modal"
            onClick={(e) => e.stopPropagation()}
            style={{ maxWidth: '600px', maxHeight: '90vh', overflow: 'auto' }}
          >
            <header className="modal__header">
              <h3>{editingSource ? 'تعديل مصدر' : 'إضافة مصدر جديد'}</h3>
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="modal__close"
              >
                ✕
              </button>
            </header>

            {testResult && (
              <TestResultBanner
                result={testResult}
                onDismiss={() => setTestResult(null)}
              />
            )}

            {discovery && (
              <div className="discovery-panel">
                <div className="discovery-panel__head">
                  <strong>نتيجة اكتشاف المنافذ</strong>
                  <span className={`badge ${discovery.success ? 'badge--ok' : 'badge--warn'}`}>
                    {discovery.success ? 'منفذ مؤكد' : 'لم يتأكد منفذ'}
                  </span>
                </div>
                <p className="muted-cell">
                  {discovery.recommended_port
                    ? `المنفذ الموصى به: ${discovery.recommended_port}/${discovery.recommended_protocol?.toUpperCase()} عبر ${discovery.recommended_collector}`
                    : 'تعذر تأكيد منفذ — تحقق من الجدار/المضيف ثم أعد المحاولة.'}
                </p>
                <div className="table-scroll">
                  <table className="table table--compact">
                    <thead>
                      <tr><th>المنفذ</th><th>البروتوكول</th><th>الخدمة</th><th>الحالة</th><th>الزمن</th></tr>
                    </thead>
                    <tbody>
                      {discovery.ports.map((probe) => (
                        <tr key={`${probe.port}-${probe.protocol}`}>
                          <td className="mono-cell">{probe.port}</td>
                          <td>{probe.protocol.toUpperCase()}</td>
                          <td>{probe.service}</td>
                          <td>
                            <span className={`badge ${probe.success ? 'badge--ok' : 'badge--warn'}`}>
                              {probe.success ? (probe.status === 'udp_sent' ? 'أُرسل' : 'مفتوح') : 'غير مؤكد'}
                            </span>
                          </td>
                          <td className="mono-cell">{probe.latency_ms ? `${probe.latency_ms.toFixed(0)} ms` : '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            <div className="form">
              {/* اسم المصدر */}
              <div className="form__field">
                <label className="form__label" htmlFor="name">
                  اسم المصدر <span className="required">*</span>
                </label>
                <input
                  id="name"
                  type="text"
                  className="input"
                  value={form.name}
                  onChange={(e) => handleFormChange('name', e.target.value)}
                  placeholder="مثال: srv-web-01 Apache Access"
                  required
                />
              </div>

              <div className="form__field">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={quickMode}
                    onChange={(e) => setQuickMode(e.target.checked)}
                  />
                  <span>إضافة سريعة — أدخل host/الجهاز فقط</span>
                </label>
                <small className="muted-cell">
                  تُنشئ المنصة الأصل تلقائياً وتختار المنافذ والبروتوكولات المعتادة للعائلة.
                </small>
              </div>

              {/* الأصل */}
              {!quickMode && (
              <div className="form__field">
                <label className="form__label" htmlFor="asset_id">
                  الأصل <span className="required">*</span>
                </label>
                {assetsQuery.isPending ? (
                  <input
                    id="asset_id"
                    type="text"
                    className="input"
                    value="جارٍ تحميل الأصول…"
                    disabled
                  />
                ) : (
                  <select
                    id="asset_id"
                    className="select"
                    value={form.asset_id}
                    onChange={(e) => handleFormChange('asset_id', e.target.value)}
                    required
                  >
                    <option value="">— اختر أصلاً —</option>
                    {(assetsQuery.data?.items ?? []).map((asset) => (
                      <option key={asset.id} value={asset.id}>
                        {asset.name} ({asset.asset_type})
                      </option>
                    ))}
                  </select>
                )}
                {assetsQuery.isError && (
                  <small style={{ color: 'var(--error)' }}>
                    تعذر تحميل الأصول
                  </small>
                )}
              </div>
              )}

              {/* نوع المصدر */}
              <div className="form__field">
                <label className="form__label" htmlFor="source_type">
                  نوع المصدر
                </label>
                <select
                  id="source_type"
                  className="select"
                  value={form.source_type}
                  onChange={(e) => handleSourceTypeChange(e.target.value)}
                >
                  <option value="windows">Windows</option>
                  <option value="linux">Linux</option>
                  <option value="network_device">جهاز شبكة</option>
                  <option value="firewall">جدار حماية</option>
                  <option value="web_server">خادم ويب</option>
                  <option value="application">تطبيق</option>
                          <option value="unknown">غير معروف</option>
                </select>
                <small className="muted-cell">
                  {activeProfiles.length
                    ? `المنافذ المقترحة: ${activeProfiles.map((item) => `${item.port}/${item.protocol.toUpperCase()}`).join(' · ')}`
                    : 'اختر النوع لعرض المنافذ المقترحة.'}
                </small>
              </div>

              {/* نوع المُجمِّع */}
              <div className="form__field">
                <label className="form__label" htmlFor="collector_type">
                  نوع المُجمِّع
                </label>
                <select
                  id="collector_type"
                  className="select"
                  value={form.collector_type}
                  onChange={(e) => handleFormChange('collector_type', e.target.value)}
                >
                  <option value="wazuh_agent">وكيل Wazuh</option>
                  <option value="syslog_ng">Syslog-ng</option>
                  <option value="filebeat">Filebeat</option>
                  <option value="winlogbeat">Winlogbeat</option>
                </select>
              </div>

              {/* البروتوكول والمنفذ */}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem' }}>
                <div className="form__field">
                  <label className="form__label" htmlFor="protocol">
                    البروتوكول
                  </label>
                  <select
                    id="protocol"
                    className="select"
                    value={form.protocol}
                    onChange={(e) => handleFormChange('protocol', e.target.value)}
                  >
                    <option value="udp">UDP</option>
                    <option value="tcp">TCP</option>
                    <option value="tls">TLS</option>
                  </select>
                </div>

                <div className="form__field">
                  <label className="form__label" htmlFor="port">
                    المنفذ
                  </label>
                  <input
                    id="port"
                    type="number"
                    className="input"
                    value={form.port}
                    onChange={(e) => handleFormChange('port', e.target.value)}
                    placeholder="514"
                    min={1}
                    max={65535}
                  />
                </div>
              </div>

              {/* endpoint */}
              <div className="form__field">
                <label className="form__label" htmlFor="endpoint">
                  عنوان الاتصال (endpoint)
                </label>
                <input
                  id="endpoint"
                  type="text"
                  className="input"
                  value={form.endpoint}
                  onChange={(e) => handleFormChange('endpoint', e.target.value)}
                  placeholder="عنوان IP أو hostname"
                />
              </div>

              {/* البيئة */}
              <div className="form__field">
                <label className="form__label" htmlFor="environment">
                  البيئة
                </label>
                <select
                  id="environment"
                  className="select"
                  value={form.environment}
                  onChange={(e) => handleFormChange('environment', e.target.value)}
                >
                  <option value="production">production</option>
                  <option value="staging">staging</option>
                  <option value="development">development</option>
                  <option value="test">test</option>
                </select>
              </div>

              {/* ملاحظات */}
              <div className="form__field">
                <label className="form__label" htmlFor="notes">
                  ملاحظات
                </label>
                <textarea
                  id="notes"
                  className="input"
                  value={form.notes}
                  onChange={(e) => handleFormChange('notes', e.target.value)}
                  rows={3}
                />
              </div>

              {/* أزرار الإجراءات */}
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginTop: '1rem' }}>
                <button
                  type="button"
                  className="button button--secondary"
                  onClick={handleDiscover}
                  disabled={!form.endpoint || discoveryMutation.isPending}
                >
                  {discoveryMutation.isPending ? 'جارٍ فحص المنافذ…' : 'اكتشاف المنافذ'}
                </button>
                <button
                  type="button"
                  className="button button--secondary"
                  onClick={handleTestProposed}
                  disabled={
                    testingConnectivity ||
                    testProposedMutation.isPending ||
                    !form.endpoint
                  }
                >
                  {testingConnectivity ? 'جارٍ الاختبار…' : '🔍 اختبار الاتصال'}
                </button>
                <button
                  type="button"
                  className="button button--primary"
                  onClick={handleCreateSubmit}
                  disabled={
                    createMutation.isPending ||
                    updateMutation.isPending ||
                    quickCreateMutation.isPending ||
                    !form.name ||
                    (quickMode ? !form.endpoint : !form.asset_id)
                  }
                >
                  {createMutation.isPending || updateMutation.isPending || quickCreateMutation.isPending
                    ? 'جارٍ الحفظ…'
                    : editingSource
                      ? 'حفظ التعديلات'
                      : quickMode
                        ? 'إضافة سريعة'
                        : 'إنشاء'}
                </button>
                <button
                  type="button"
                  className="button"
                  onClick={() => setShowCreateModal(false)}
                >
                  إلغاء
                </button>
              </div>

              {createMutation.isError && (
                <p className="notice notice--error" style={{ marginTop: '0.5rem' }}>
                  {String(createMutation.error)}
                </p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ─── نافذة التفاصيل ─── */}
      {viewingSource && (
        <div className="modal-overlay" onClick={() => setViewingSource(null)}>
          <div
            className="modal"
            onClick={(e) => e.stopPropagation()}
            style={{ maxWidth: '700px', maxHeight: '90vh', overflow: 'auto' }}
          >
            <header className="modal__header">
              <h3>{viewingSource.name}</h3>
              <button
                type="button"
                onClick={() => setViewingSource(null)}
                className="modal__close"
              >
                ✕
              </button>
            </header>

            <dl className="card__stats">
              <div>
                <dt>النوع</dt>
                <dd>{SOURCE_TYPE_LABELS[viewingSource.source_type] ?? viewingSource.source_type}</dd>
              </div>
              <div>
                <dt>المُجمِّع</dt>
                <dd>
                  {COLLECTOR_TYPE_LABELS[viewingSource.collector_type] ??
                    viewingSource.collector_type}
                </dd>
              </div>
              <div>
                <dt>البروتوكول</dt>
                <dd>{PROTOCOL_LABELS[viewingSource.protocol] ?? viewingSource.protocol}</dd>
              </div>
              <div>
                <dt>endpoint</dt>
                <dd>{viewingSource.endpoint ?? '—'}</dd>
              </div>
              <div>
                <dt>المنفذ</dt>
                <dd>{viewingSource.port ?? '—'}</dd>
              </div>
              <div>
                <dt>الحالة</dt>
                <dd>
                  <StatusBadge status={viewingSource.status} />
                </dd>
              </div>
              <div>
                <dt>حالة التحقق</dt>
                <dd>
                  {CONFIGURATION_STATUS_LABELS[viewingSource.configuration_status] ??
                    viewingSource.configuration_status}
                </dd>
              </div>
              <div>
                <dt>حالة الصحة</dt>
                <dd>
                  {HEALTH_STATUS_LABELS[viewingSource.health_status] ??
                    viewingSource.health_status}
                </dd>
              </div>
              <div>
                <dt>مفعَّل</dt>
                <dd>{viewingSource.enabled ? '✅' : '❌'}</dd>
              </div>
              <div>
                <dt>آخر ظهور</dt>
                <dd>
                  {viewingSource.last_seen
                    ? new Date(viewingSource.last_seen).toLocaleString('ar')
                    : '—'}
                </dd>
              </div>
              <div>
                <dt>آخر حدث</dt>
                <dd>
                  {viewingSource.last_event_at
                    ? new Date(viewingSource.last_event_at).toLocaleString('ar')
                    : '—'}
                </dd>
              </div>
              <div>
                <dt>تاريخ الإنشاء</dt>
                <dd>{new Date(viewingSource.created_at).toLocaleString('ar')}</dd>
              </div>
              {viewingSource.notes && (
                <div>
                  <dt>ملاحظات</dt>
                  <dd>{viewingSource.notes}</dd>
                </div>
              )}
            </dl>

            <div style={{ display: 'flex', gap: '0.5rem', marginTop: '1rem' }}>
              <button
                type="button"
                className="button button--secondary"
                onClick={() => {
                  setViewingSource(null)
                  openEdit(viewingSource)
                }}
              >
                ✏️ تعديل
              </button>
              <button
                type="button"
                className="button"
                onClick={() => setViewingSource(null)}
              >
                إغلاق
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}