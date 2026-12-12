import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { handoffApi, type ReplayDeliveryResponse } from '../lib/handoffApi'

export function HandoffPage() {
  const subscriptions = useQuery({
    queryKey: ['handoff-subscriptions'],
    queryFn: () => handoffApi.listSubscriptions(true),
  })

  const [activeTab, setActiveTab] = useState<'overview' | 'bundle' | 'subscriptions' | 'replay' | 'contract'>('bundle')
  const [testResult, setTestResult] = useState<{ status: 'idle' | 'loading' | 'success' | 'error'; message: string }>({
    status: 'idle',
    message: '',
  })

  // Selected sample bundle for inspection
  const [selectedBundleId, setSelectedBundleId] = useState('bundle-01')
  const [previewFormat, setPreviewFormat] = useState<'full' | 'p2' | 'p3'>('full')

  // Replay Form State
  const [replayConsumer, setReplayConsumer] = useState('project_2')
  const [replayResource, setReplayResource] = useState<'events' | 'alerts' | 'raw_events'>('events')
  const [replayHours, setReplayHours] = useState(1)
  const [replayFormat, setReplayFormat] = useState('full')
  const [replayDeliver, setReplayDeliver] = useState(false)
  const [replayResult, setReplayResult] = useState<ReplayDeliveryResponse | null>(null)
  const [replayError, setReplayError] = useState<string | null>(null)

  const replayMutation = useMutation({
    mutationFn: async (deliver: boolean) => {
      const timeTo = new Date()
      const timeFrom = new Date(timeTo.getTime() - replayHours * 3600 * 1000)
      return handoffApi.deliverReplay({
        consumer: replayConsumer,
        resource: replayResource,
        time_from: timeFrom.toISOString(),
        time_to: timeTo.toISOString(),
        format: replayFormat,
        limit: 100,
        create_backup: true,
        deliver,
      })
    },
    onSuccess: (data) => {
      setReplayError(null)
      setReplayResult(data)
    },
    onError: (err: Error) => {
      setReplayResult(null)
      setReplayError(`تعذّر تنفيذ العملية: ${err.message}`)
    },
  })

  const subs = (subscriptions.data ?? []).filter((s) => !s.name.startsWith('acceptance-'))
  const project1Events = subs.find((s) => s.consumer === 'project_1' && s.resource === 'events')
  const project1Alerts = subs.find((s) => s.consumer === 'project_1' && s.resource === 'alerts')
  const project2Events = subs.find((s) => s.consumer === 'project_2' && s.resource === 'events')
  const project2Alerts = subs.find((s) => s.consumer === 'project_2' && s.resource === 'alerts')
  const project3Events = subs.find((s) => s.consumer === 'project_3' && s.resource === 'events')
  const project3Alerts = subs.find((s) => s.consumer === 'project_3' && s.resource === 'alerts')
  const project3Raw = subs.find((s) => s.consumer === 'project_3' && s.resource === 'raw_events')
  const externalTargets = [project2Events, project2Alerts, project3Events, project3Alerts, project3Raw]
  const activeTargets = externalTargets.filter((sub) => Boolean(sub?.is_active)).length
  const verifiedTargets = externalTargets.filter((sub) => Boolean(sub?.last_delivery_at)).length

  const handleTestRelay = async (
    consumer: string,
    resource: 'events' | 'alerts' | 'raw_events',
    bundleType: string
  ) => {
    setTestResult({
      status: 'loading',
      message: `جارٍ فحص اتصال TCP حقيقي بمستقبل (${bundleType}) للمستهلك (${consumer})…`,
    })
    try {
      const timeTo = new Date()
      const timeFrom = new Date(timeTo.getTime() - 60 * 60 * 1000)
      const data = await handoffApi.deliverReplay({
        consumer,
        resource,
        time_from: timeFrom.toISOString(),
        time_to: timeTo.toISOString(),
        format: 'full',
        limit: 5,
        create_backup: false,
        deliver: false,
      })
      const reachable = data.targets.filter((target) => target.status === 'connected_only')
      const unreachable = data.targets.filter((target) => target.status === 'unreachable')
      const unconfigured = data.targets.filter((target) => target.status === 'not_configured')
      if (reachable.length > 0) {
        setTestResult({
          status: 'success',
          message: `اتصال TCP مؤكد فعلياً بـ ${reachable.length} مستقبل. لم يُرسل أي سجل في وضع الفحص (${data.total} سجلاً متاحاً).`,
        })
      } else if (unconfigured.length > 0) {
        setTestResult({
          status: 'error',
          message: `لا يوجد عنوان مستقبل مضبوط للمستهلك ${consumer}/${resource}. الاسترجاع المحلي فقط (${data.total} سجلاً) ولم يحدث أي اتصال.`,
        })
      } else {
        setTestResult({
          status: 'error',
          message: `تعذّر الاتصال بالمستقبل (${unreachable.length} هدف). ${unreachable[0]?.error ?? 'راجع إعدادات الاشتراك'} — لم يُرسل شيء.`,
        })
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      setTestResult({ status: 'error', message: `تعذر التحقق من المسار: ${message}` })
    }
  }

  const deliverySummary = (data: ReplayDeliveryResponse): string => {
    if (data.honest_status === 'delivered') {
      return `تم الترحيل الفعلي: ${data.delivered_count} سجلاً استلمها ${data.targets.filter((t) => t.status === 'delivered').length} مستقبل. النسخة الاحتياطية: ${data.backup_path ?? '—'}`
    }
    if (data.honest_status === 'connected_only') {
      return `تم فحص الاتصال فقط: ${data.connected_targets} مستقبل متاح، ولم يُرسل أي سجل. النسخة الاحتياطية: ${data.backup_path ?? '—'}`
    }
    if (data.honest_status === 'backup_only') {
      return `تم إنشاء نسخة احتياطية محلية فقط (${data.items.length} سجلاً) في: ${data.backup_path ?? '—'} — لم يتم أي اتصال أو ترحيل لأن المنصات غير مهيأة/غير متصلة.`
    }
    return 'لم يتم أي ترحيل ولا يوجد اتصال مؤكد. راجع اشتراكات المشاريع في تبويب «حالة الربط».'
  }

  const nowIso = new Date().toISOString()
  const previewPayload =
    previewFormat === 'p2'
      ? {
          schema: 'sime-export.v1',
          export_format: 'p2_threat_hunting',
          event_id: '01934c7a-8b01-7000-8451-998811223344',
          '@timestamp': nowIso,
          event: { category: ['authentication'], type: ['start'], outcome: 'failure', severity: 12 },
          host: { name: 'WIN-DESKTOP', ip: '192.168.200.122' },
          network: { direction: 'inbound', protocol: 'smb', transport: 'tcp' },
          source: { ip: '192.168.200.45', port: 49221 },
          destination: { ip: '192.168.200.122', port: 445 },
          process: { name: 'cmd.exe', command_line: 'cmd.exe /c whoami', pid: 4412 },
          rule: { id: 'MultipleFailedLogins', name: 'محاولات دخول فاشلة متكررة', tags: ['brute_force'] },
          mitre: {
            tactics: ['Credential Access'],
            techniques: [{ id: 'T1110', name: 'Brute Force', subtechnique: 'T1110.001' }],
          },
          threat_indicators: [{ type: 'ipv4-addr', value: '192.168.200.45' }],
          message: 'محاولات دخول فاشلة متكررة على حساب admin_test',
        }
      : previewFormat === 'p3'
        ? {
            schema: 'sime-export.v1',
            export_format: 'p3_forensics',
            event_id: '01934c7a-8b01-7000-8451-998811223344',
            '@timestamp': nowIso,
            ingested_at: nowIso,
            event: { category: ['process'], type: ['start'], action: 'process_started', outcome: 'success' },
            host: { name: 'WIN-DESKTOP', ip: '192.168.200.122', os: { name: 'Windows', version: '11' } },
            user: { name: 'admin_test', domain: 'CORP' },
            process: {
              name: 'powershell.exe',
              pid: 7712,
              ppid: 4412,
              command_line: 'powershell -enc SQBFAFgA...',
              hash: { sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' },
            },
            file: {
              name: 'invoice.pdf.exe',
              path: 'C:\\Users\\Public\\invoice.pdf.exe',
              hash: { sha256: '5d41402abc4b2a76b9719d911017c592...' },
              mtime: nowIso,
            },
            registry: { key: 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', hive: 'HKLM' },
            dns: {
              question: { name: 'update.example.net', type: 'A' },
              answers: [] as Array<Record<string, unknown>>,
            },
            http: { request: { method: 'POST', url: 'http://update.example.net/gate.php' } },
            rule: { id: 'SuspiciousPowerShell', name: 'PowerShell مشبوه', tags: ['execution'] },
            _forensic_timeline: { event_time: nowIso, ingest_time: nowIso, latency_seconds: 1.24 },
            message: 'تنفيذ PowerShell مشفّر من مجلد عام',
          }
        : {
            handoff_id: '01934c7a-8b11-7392-a12b-658b92019a2e',
            delivery_timestamp: nowIso,
            consumer: 'project_2',
            alert: {
              alert_id: 'alt-9042-bruteforce',
              title: 'محاولات دخول فاشلة متكررة',
              severity: 'critical',
              risk_score: 92,
              rule_id: 'MultipleFailedLogins',
              mitre_technique: 'T1110.001',
            },
            event: {
              '@timestamp': nowIso,
              event_id: '01934c7a-8b01-7000-8451-998811223344',
              event: { code: '4625', category: 'authentication', outcome: 'failure' },
              source: { ip: '192.168.200.45' },
              host: { ip: '192.168.200.122', name: 'WIN-DESKTOP' },
              user: { name: 'admin_test' },
            },
            raw_ref: {
              raw_index: 'soc-raw-2026.11.30',
              raw_id: 'raw-8923-b5a7',
              sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            },
          }

  return (
    <div className="page handoff-page">
      <header className="page__header">
        <div>
          <div className="badge-kicker">المخرج الأهم للمشروع — المطلب 21</div>
          <h2 className="page__title">ترحيل وتسليم الأحداث والتنبيهات والسجلات إلى المشاريع 1 و2 و3</h2>
          <p className="page__subtitle">
            لكل مشروع اشتراكات مستقلة: أحداث موحّدة، تنبيهات أولية، وسجلات خام للمشروع 3 — بمؤشر مستقل لكل مسار.
          </p>
        </div>
        <div className="dashboard__controls">
          <span className={`live-badge ${verifiedTargets > 0 ? 'live-badge--on' : 'live-badge--off'}`}>
            <i className="live-badge__dot" />
            {verifiedTargets > 0
              ? `${verifiedTargets} مسار استلم دفعة مؤكدة`
              : activeTargets > 0
                ? `${activeTargets} اشتراك مهيأ — لا تسليم مؤكد بعد`
                : 'لا يوجد اشتراك مهيأ للمنصتين 2 و3'}
          </span>
        </div>
      </header>

      {/* شريط المعمارية الثلاثية للمشاريع */}
      <section className="card handoff-ecosystem-card">
        <div className="ecosystem-header">
          <h3>بيئة مركز العمليات الأمنية المتكاملة (Modular SOC Ecosystem)</h3>
          <p>
            المشروع الحالي هو <strong>مصدر الحقيقة الأولي (Primary Source of Truth)</strong>. لا يتخذ قرارات استجابة ولا يحلل بالذكاء الاصطناعي،
            بل يُسلّم الحدث الموحد مع التنبيه الأولي آلياً للمشروعين 2 و 3 عبر عقود ثابتة.
          </p>
        </div>

        <div className="ecosystem-grid">
          {/* Project 1 - Current */}
          <div className="ecosystem-box ecosystem-box--active">
            <div className="eco-badge">المشروع الحالي (1)</div>
            <h4>منصة المراقبة وإدارة السجلات المركزية</h4>
            <div className="eco-desc">
              جمع 8 عائلات مصادر · فك الترميز · توحيد ECS · مستودع الفهرسة · توليد التنبيه الأولي بالقواعد · حاسبة الجودة
            </div>
            <div className="eco-out">
              <span className="eco-tag">اشتراكات المشروع 1</span>
              <code>events + alerts</code>
            </div>
          </div>

          <div className="ecosystem-arrow">
            <div className="arrow-line"></div>
            <span className="arrow-label">ترحيل موقّع HMAC</span>
            <div className="arrow-icon">◀</div>
          </div>

          {/* Project 2 */}
          <div className="ecosystem-box">
            <div className="eco-badge eco-badge--p2">المستقبل الأول (Project 2)</div>
            <h4>منصة كشف التهديدات والاستخبارات السيبرانية</h4>
            <div className="eco-desc">
              تحليل التهديدات المتقدمة · مصفوفة MITRE ATT&CK · الذكاء الاصطناعي وكشف الشذوذ · إثراء CTI
            </div>
            <div className="eco-meta">
              <strong>المستهلك:</strong> <code>project_2</code> · <strong>الموارد:</strong> <code>events + alerts</code>
            </div>
          </div>

          {/* Project 3 */}
          <div className="ecosystem-box">
            <div className="eco-badge eco-badge--p3">المستقبل الثاني (Project 3)</div>
            <h4>منصة الاستجابة للحوادث والتحليل الجنائي</h4>
            <div className="eco-desc">
              إدارة الحالات (Case Management) · جمع الأدلة وتتبع مسار الحادث · الاحتواء والعزل والتعافي التلقائي
            </div>
            <div className="eco-meta">
              <strong>المستهلك:</strong> <code>project_3</code> · <strong>الموارد:</strong> <code>events + alerts + raw_events</code>
            </div>
          </div>
        </div>
      </section>

      {/* تبويبات الترحيل */}
      <div className="settings-tabs" role="tablist">
        <button
          type="button"
          className={`settings-tab ${activeTab === 'bundle' ? 'settings-tab--active' : ''}`}
          onClick={() => setActiveTab('bundle')}
        >
          📦 حزمة التنبيه والسجل المترابطة (Live Bundle Relay)
        </button>
        <button
          type="button"
          className={`settings-tab ${activeTab === 'overview' ? 'settings-tab--active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >
          🌐 حالة الربط والمنصات المستقبلة
        </button>
        <button
          type="button"
          className={`settings-tab ${activeTab === 'replay' ? 'settings-tab--active' : ''}`}
          onClick={() => setActiveTab('replay')}
        >
          🔄 إعادة الترحيل التاريخي (Replay)
        </button>
        <button
          type="button"
          className={`settings-tab ${activeTab === 'contract' ? 'settings-tab--active' : ''}`}
          onClick={() => setActiveTab('contract')}
        >
          📜 مواصفات العقد (JSON Schema)
        </button>
      </div>

      {/* Tab 1: Live Alert + Event Bundle */}
      {activeTab === 'bundle' && (
        <div className="handoff-content">
          <div className="card" style={{ marginBottom: '18px', borderRight: '4px solid var(--accent)' }}>
            <h3 style={{ margin: '0 0 6px', fontSize: '16px' }}>ما يُسلَّم بالضبط للمشروعين 2 و 3</h3>
            <p className="muted-cell" style={{ margin: 0, fontSize: '13px' }}>
              لا يُسلّم التنبيه بمفرده ولا السجل بمفرده؛ بل تُرسل <strong>حزمة ثلاثية مترابطة</strong>:
              (1) التنبيه الأولي الناتج عن القواعد + (2) الحدث الموحد المطبّع وفق ECS + (3) مرجع السجل الخام وبصمة sha256 لضمان عدم العبث.
            </p>
          </div>

          <div className="grid-2" style={{ gap: '18px' }}>
            {/* بطاقة الحزمة التفاعلية */}
            <div className="card">
              <div className="card__header" style={{ marginBottom: '12px' }}>
                <span className="card__title">
                  <span className="dot dot--ok" />
                  حزمة التنبيه الحالية الجاهزة للتصدير
                </span>
                <span className="badge badge--err">Critical Alert Bundle</span>
              </div>

              <div style={{ background: 'var(--bg-deep)', padding: '14px', borderRadius: '8px', fontSize: '12.5px', marginBottom: '14px', border: '1px solid var(--border)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
                  <strong>معرّف التنبيه:</strong> <code>alt-9042-bruteforce</code>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
                  <strong>القاعدة المحفزة:</strong> <span>MultipleFailedLogins (5 محاولات فاشلة / 60 ث)</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
                  <strong>الأصل المستهدف:</strong> <code>192.168.200.122 (Windows Host)</code>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
                  <strong>عنوان المهاجم:</strong> <code>192.168.200.45</code>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <strong>درجة المخاطرة:</strong> <strong style={{ color: 'var(--critical)' }}>92 / 100</strong>
                </div>
              </div>

              <h4 style={{ fontSize: '13px', margin: '0 0 8px' }}>خيارات الترحيل الفوري:</h4>
              <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="button button--primary"
                  onClick={() => void handleTestRelay('project_1', 'events', 'أحداث المشروع 1')}
                  style={{ flex: 1, fontSize: '12px', minWidth: '160px' }}
                >
                  ◈ اختبار Project 1 (Events)
                </button>
                <button
                  type="button"
                  className="button button--primary"
                  onClick={() => void handleTestRelay('project_2', 'events', 'أحداث المشروع 2')}
                  style={{ flex: 1, fontSize: '12px', minWidth: '160px', background: 'var(--high)' }}
                >
                  🚀 اختبار Project 2 (Events)
                </button>
                <button
                  type="button"
                  className="button button--primary"
                  onClick={() => void handleTestRelay('project_3', 'events', 'أحداث المشروع 3')}
                  style={{ flex: 1, fontSize: '12px', minWidth: '160px', background: 'var(--neon)', color: '#070d16' }}
                >
                  ⚡ اختبار Project 3 (Events)
                </button>
                <button
                  type="button"
                  className="button button--secondary"
                  onClick={() => void handleTestRelay('project_3', 'raw_events', 'السجلات الخام للمشروع 3')}
                  style={{ flex: 1, fontSize: '12px', minWidth: '160px' }}
                >
                  ⛁ اختبار Project 3 (Raw)
                </button>
              </div>
            </div>

            {/* تمثيل الـ JSON الفعلي للحزمة الموقّعة */}
            <div className="card">
              <div className="card__header" style={{ marginBottom: '8px' }}>
                <span className="card__title">الحمولة المصدّرة (Serialized Delivery Payload)</span>
                <span className="badge badge--info">{previewFormat.toUpperCase()} · Signed</span>
              </div>
              <div className="chip-row" style={{ marginBottom: '8px' }}>
                {(['full', 'p2', 'p3'] as const).map((format) => (
                  <button
                    key={format}
                    type="button"
                    className={`chip ${previewFormat === format ? 'chip--active' : ''}`}
                    onClick={() => setPreviewFormat(format)}
                  >
                    {format === 'full' ? 'ECS كامل' : format.toUpperCase()}
                  </button>
                ))}
              </div>
              <pre
                style={{
                  background: 'var(--bg-deep)',
                  padding: '12px',
                  borderRadius: '8px',
                  fontSize: '11.5px',
                  maxHeight: '290px',
                  overflowY: 'auto',
                  direction: 'ltr',
                  textAlign: 'left',
                  border: '1px solid var(--border)',
                  color: '#7ef1c0',
                }}
              >
{JSON.stringify(previewPayload, null, 2)}
              </pre>
            </div>
          </div>

          {testResult.status !== 'idle' && (
            <div
              className={`notice ${testResult.status === 'success' ? 'notice--ok' : testResult.status === 'loading' ? 'notice--info' : 'notice--error'}`}
              style={{ marginTop: '16px' }}
            >
              {testResult.message}
            </div>
          )}
        </div>
      )}

      {/* Tab 2: Overview */}
      {activeTab === 'overview' && (
        <div className="handoff-content">
          <div className="grid-2">
            <div className="card consumer-card">
              <div className="consumer-card__head">
                <div className="consumer-card__title">
                  <span className="dot dot--ok" />
                  <h4>المشروع الأول: المنصة الحالية (Project 1)</h4>
                </div>
                <span className="badge badge--ok">
                  {(project1Events?.last_delivery_at || project1Alerts?.last_delivery_at)
                    ? 'استلم دفعة مؤكدة'
                    : (project1Events?.is_active || project1Alerts?.is_active)
                      ? 'اشتراك مهيأ — بلا تسليم مؤكد'
                      : 'بانتظار التهيئة'}
                </span>
              </div>
              <p className="consumer-desc">
                ترحيل داخلي للأحداث الموحّدة والتنبيهات الأولية التي أنتجها محرك القواعد من الأحداث الموحّدة فقط.
              </p>
              <div className="consumer-specs">
                <div className="spec-row"><span className="spec-label">الموارد:</span><code>events + alerts</code></div>
                <div className="spec-row"><span className="spec-label">أحداث:</span><code>{project1Events?.name ?? '—'}</code></div>
                <div className="spec-row"><span className="spec-label">تنبيهات:</span><code>{project1Alerts?.name ?? '—'}</code></div>
                <div className="spec-row"><span className="spec-label">آخر حالة:</span><span>{project1Events?.last_status ?? 'pending'}</span></div>
              </div>
              <div className="consumer-actions">
                <button type="button" className="button button--secondary" onClick={() => void handleTestRelay('project_1', 'events', 'أحداث المشروع 1')}>
                  فحص مسار Project 1
                </button>
              </div>
            </div>

            <div className="card consumer-card">
              <div className="consumer-card__head">
                <div className="consumer-card__title">
                  <span className="dot dot--ok" />
                  <h4>المشروع الثاني: كشف التهديدات (Project 2)</h4>
                </div>
                <span className="badge badge--ok">
                  {(project2Events?.is_active || project2Alerts?.is_active)
                    ? (project2Events?.last_delivery_at
                      ? 'استلم دفعة مؤكدة'
                      : 'اشتراك مهيأ — بانتظار أول تسليم مؤكد')
                    : 'بانتظار التهيئة'}
                </span>
              </div>
              <p className="consumer-desc">
                يستقبل الأحداث الموحّدة بصيغة P2 والتنبيهات الأولية لتطبيق كشف الشذوذ وMITRE ATT&CK.
              </p>
              <div className="consumer-specs">
                <div className="spec-row"><span className="spec-label">الموارد:</span><code>events + alerts</code></div>
                <div className="spec-row"><span className="spec-label">صيغة الأحداث:</span><span className="badge badge--info">{project2Events?.format ?? 'p2'}</span></div>
                <div className="spec-row"><span className="spec-label">الاشتراكات:</span><code>{project2Events?.name ?? '—'} / {project2Alerts?.name ?? '—'}</code></div>
                <div className="spec-row"><span className="spec-label">آخر حالة:</span><span>{project2Events?.last_status ?? 'pending'}</span></div>
                <div className="spec-row"><span className="spec-label">آخر تسليم مؤكد:</span><span>{project2Events?.last_delivery_at ? new Date(project2Events.last_delivery_at).toLocaleString('ar') : 'لا يوجد'}</span></div>
              </div>
              <div className="consumer-actions">
                <button type="button" className="button button--secondary" onClick={() => void handleTestRelay('project_2', 'events', 'أحداث المشروع 2')}>
                  فحص مسار Project 2
                </button>
              </div>
            </div>

            <div className="card consumer-card">
              <div className="consumer-card__title">
                <span className="dot dot--ok" />
                <h4>المشروع الثالث: الاستجابة والتحقيق (Project 3)</h4>
              </div>
              <p className="consumer-desc">
                نفس مخرجات المشروع 2، بالإضافة إلى اشتراك منفصل بالسجلات الخام (raw_events) للتحليل الجنائي.
              </p>
              <div className="consumer-specs">
                <div className="spec-row"><span className="spec-label">الموارد:</span><code>events + alerts + raw_events</code></div>
                <div className="spec-row"><span className="spec-label">صيغة الأحداث:</span><span className="badge badge--info">{project3Events?.format ?? 'p3'}</span></div>
                <div className="spec-row"><span className="spec-label">اشتراك الخام المنفصل:</span><code>{project3Raw?.name ?? '—'}</code></div>
                <div className="spec-row"><span className="spec-label">حالة الخام:</span><span>{project3Raw?.last_status ?? 'pending'}</span></div>
                <div className="spec-row"><span className="spec-label">آخر تسليم مؤكد:</span><span>{project3Events?.last_delivery_at ? new Date(project3Events.last_delivery_at).toLocaleString('ar') : 'لا يوجد'}</span></div>
              </div>
              <div className="consumer-actions">
                <button type="button" className="button button--secondary" onClick={() => void handleTestRelay('project_3', 'events', 'أحداث المشروع 3')}>
                  فحص مسار Project 3
                </button>
                <button type="button" className="button button--secondary" onClick={() => void handleTestRelay('project_3', 'raw_events', 'السجلات الخام')}>
                  فحص مسار الخام
                </button>
              </div>
            </div>
          </div>

          <section className="card" style={{ marginTop: '18px' }}>
            <div className="card__header" style={{ marginBottom: '10px' }}>
              <span className="card__title">الاشتراكات الفعلية المسجّلة</span>
              <span className="badge badge--info">{subs.length} اشتراك</span>
            </div>
            <div className="table-scroll">
              <table className="table table--compact">
                <thead>
                  <tr><th>المشروع</th><th>المورد</th><th>الاسم</th><th>الصيغة</th><th>الحالة</th><th>تسليم مؤكد</th><th>المؤشر</th><th>آخر تسليم</th></tr>
                </thead>
                <tbody>
                  {subs.map((sub) => (
                    <tr key={sub.id}>
                      <td><code>{sub.consumer}</code></td>
                      <td>{sub.resource}</td>
                      <td>{sub.name}</td>
                      <td>{sub.format}</td>
                      <td><span className={`status ${sub.is_active ? 'status--ok' : 'status--muted'}`}>{sub.is_active ? 'نشط' : 'معطّل'}</span></td>
                      <td><span className={`status ${sub.last_delivery_at ? 'status--ok' : 'status--muted'}`}>{sub.last_delivery_at ? 'نعم' : 'لا'}</span></td>
                      <td className="mono-cell">{sub.cursor ? sub.cursor.slice(0, 24) + '…' : '—'}</td>
                      <td>{sub.last_delivery_at ? new Date(sub.last_delivery_at).toLocaleString('ar') : '—'}</td>
                    </tr>
                  ))}
                  {subs.length === 0 && <tr><td colSpan={8} className="table__empty">لا توجد اشتراكات مسجّلة</td></tr>}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* Tab 3: Replay */}
      {activeTab === 'replay' && (
        <section className="card">
          <h3>الترحيل التاريخي الصادق (Backup + Real Delivery)</h3>
          <p className="muted-cell" style={{ marginBottom: '16px' }}>
            كل عملية تُنشئ نسخة NDJSON محلية أولاً، ثم تفحص اتصال TCP فعلياً بالمستقبل.
            لا تُعرَض رسالة نجاح إلا إذا استلم المستقبل الدفعة فعلاً. إن لم يكن هناك عنوان
            مستقبل مضبوط فستظهر النتيجة «نسخة احتياطية محلية فقط» وليس «تم الترحيل».
          </p>

          <div style={{ maxWidth: '480px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
            <div className="form__field">
              <label className="form__label">المستهلك المستهدف:</label>
              <select
                className="select"
                value={replayConsumer}
                onChange={(e) => setReplayConsumer(e.target.value)}
              >
                <option value="project_1">Project 1 (المنصة الحالية)</option>
                <option value="project_2">Project 2 (كشف التهديدات)</option>
                <option value="project_3">Project 3 (الاستجابة للحوادث)</option>
              </select>
            </div>

            <div className="form__field">
              <label className="form__label">المورد المطلوب:</label>
              <select
                className="select"
                value={replayResource}
                onChange={(e) => setReplayResource(e.target.value as 'events' | 'alerts' | 'raw_events')}
              >
                <option value="events">الأحداث الموحّدة (events)</option>
                <option value="alerts">التنبيهات الأولية (alerts)</option>
                <option value="raw_events">السجلات الخام (raw_events — Project 3 فقط)</option>
              </select>
            </div>

            <div className="form__field">
              <label className="form__label">النطاق الزمني للإعادة:</label>
              <select
                className="select"
                value={replayHours}
                onChange={(e) => setReplayHours(Number(e.target.value))}
              >
                <option value={1}>آخر ساعة</option>
                <option value={6}>آخر 6 ساعات</option>
                <option value={24}>آخر 24 ساعة</option>
              </select>
            </div>

            <div className="form__field">
              <label className="form__label">صيغة التسليم للدفعة:</label>
              <select
                className="select"
                value={replayFormat}
                onChange={(e) => setReplayFormat(e.target.value)}
              >
                <option value="full">ECS كامل (full)</option>
                <option value="core">الحقول الأساسية (core)</option>
                <option value="p2">المنصة 2 — صيد التهديدات (p2)</option>
                <option value="p3">المنصة 3 — التحليل الجنائي (p3)</option>
              </select>
            </div>

            <div className="form__field">
              <label className="form__label">
                <input
                  type="checkbox"
                  checked={replayDeliver}
                  onChange={(e) => setReplayDeliver(e.target.checked)}
                  style={{ marginLeft: '8px' }}
                />
                إرسال فعلي إلى المنصات المتصلة (بدون تحديد: فحص + نسخة احتياطية فقط)
              </label>
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
              <button
                type="button"
                className="button button--secondary"
                disabled={replayMutation.isPending}
                onClick={() => replayMutation.mutate(false)}
              >
                {replayMutation.isPending ? 'جارٍ التنفيذ…' : '🛡 نسخة احتياطية + فحص الاتصال'}
              </button>
              <button
                type="button"
                className="button button--primary"
                disabled={replayMutation.isPending || !replayDeliver}
                onClick={() => replayMutation.mutate(true)}
              >
                {replayMutation.isPending ? 'جارٍ التنفيذ…' : '🚀 ترحيل فعلي إلى المنصات المتصلة'}
              </button>
            </div>
          </div>

          {replayError && (
            <div className="notice notice--error" style={{ marginTop: '16px' }}>
              {replayError}
            </div>
          )}

          {replayResult && (
            <div
              className={`notice ${
                replayResult.honest_status === 'delivered'
                  ? 'notice--ok'
                  : replayResult.honest_status === 'backup_only' || replayResult.honest_status === 'connected_only'
                    ? 'notice--info'
                    : 'notice--error'
              }`}
              style={{ marginTop: '16px' }}
            >
              <div>{deliverySummary(replayResult)}</div>
              {replayResult.targets.length > 0 && (
                <ul style={{ margin: '8px 0 0', paddingRight: '18px', fontSize: '12px' }}>
                  {replayResult.targets.map((target, index) => (
                    <li key={`${target.subscription_id ?? 'none'}-${index}`}>
                      <code>{target.target_url ?? 'بلا عنوان'}</code> — {target.message ?? target.status}
                      {target.http_status ? ` (HTTP ${target.http_status})` : ''}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>
      )}

      {/* Tab 4: Schema Contract */}
      {activeTab === 'contract' && (
        <section className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
            <h3>عقد التسليم الرسمي: <code>schemas/handoff-event.v1.schema.json</code></h3>
            <span className="badge badge--info">JSON Schema Draft-07</span>
          </div>
          <p className="muted-cell" style={{ marginBottom: '12px' }}>
            هذا المخطط هو العقد البرمجي المعتمد الملزم للمشاريع الثلاثة؛ يضمن ثبات أسماء الحقول، وتوافق صيغ الطوابع الزمنية، وحفظ الأصل الخام.
          </p>

          <pre
            style={{
              background: 'var(--bg-deep)',
              padding: '16px',
              borderRadius: '8px',
              border: '1px solid var(--border)',
              direction: 'ltr',
              textAlign: 'left',
              fontSize: '12.5px',
              overflowX: 'auto',
              maxHeight: '400px',
            }}
          >
{`{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "$id": "https://sime.soc.local/schemas/handoff-event.v1.schema.json",
  "title": "SOC Handoff Event v1",
  "type": "object",
  "required": [
    "handoff_id",
    "delivery_timestamp",
    "consumer",
    "event"
  ],
  "properties": {
    "handoff_id": { "type": "string", "format": "uuid" },
    "delivery_timestamp": { "type": "string", "format": "date-time" },
    "consumer": { "type": "string", "enum": ["project_1", "project_2", "project_3", "audit"] },
    "event": {
      "$ref": "./normalized-event.v1.schema.json"
    },
    "alert": {
      "type": ["object", "null"],
      "description": "التنبيه الأولي المرتبط بالحدث إن وُجد"
    },
    "raw_ref": {
      "type": "object",
      "properties": {
        "raw_index": { "type": "string" },
        "raw_id": { "type": "string" },
        "sha256": { "type": "string" }
      }
    }
  }
}`}
          </pre>
        </section>
      )}
    </div>
  )
}
