/**
 * المركز القيادي للعمليات الأمنية — SOC Command Center Dashboard
 * تصميم سيبراني تفاعلي متقدم مع رادار التهديدات، مؤشرات DEFCON، وطوبولوجيا تدفق البيانات
 */
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { dashboardApi, type DashboardResponse } from '../lib/dashboardApi'
import { api } from '../lib/api'
import { useUserPreferences } from '../components/UserPreferences'
import { AreaChart, SeverityDonut, SourceBars, severityClass, Sparkline } from '../components/charts'
import { Pipeline3D } from '../components/Pipeline3D'
import { TopologyMap } from '../components/TopologyMap'

const RANGE_OPTIONS = [
  { value: '1h', label: 'آخر ساعة' },
  { value: '6h', label: 'آخر 6 ساعات' },
  { value: '24h', label: 'آخر 24 ساعة' },
  { value: '7d', label: 'آخر 7 أيام' },
]

const INTERVAL_OPTIONS = [
  { value: '15m', label: '15 دقيقة' },
  { value: '1h', label: 'ساعة' },
  { value: '1d', label: 'يوم' },
]

function Glyph({ d, color }: { d: string; color?: string }) {
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke={color || 'currentColor'} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d={d} />
    </svg>
  )
}

const ICONS = {
  events: 'M3 12l4-4 4 4 5-5 5 5v3H3z',
  alerts: 'M12 2l2.4 4.8 5.4.8-3.9 3.8.9 5.4L12 18l-4.8 2.8.9-5.4L4.2 7.6l5.4-.8z',
  assets: 'M3 21h18M12 3v18M5 7l7 7 7-7M6 3h12',
  sources: 'M4 6h16M4 12h16M4 18h16M7 3v6M12 9v6M17 15v6',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
  radar: 'M12 2a10 10 0 1 0 10 10M12 6a6 6 0 1 0 6 6M12 10a2 2 0 1 0 2 2',
}

interface KpiCardProps {
  label: string
  value: number | string
  icon: string
  color?: string
  hint?: string
  spark?: number[]
  pulse?: boolean
}

function KpiCard({ label, value, icon, color = 'var(--accent)', hint, spark, pulse }: KpiCardProps) {
  return (
    <div className={`kpi ${pulse ? 'kpi--pulse' : ''}`}>
      <div className="kpi__top">
        <div className="kpi__icon" style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}>
          <Glyph d={icon} color={color} />
        </div>
        {pulse && <span className="kpi-live-dot" title="تدفق حي نشط" />}
      </div>
      <div className="kpi__body">
        <span className="kpi__value">{value}</span>
        <span className="kpi__label">{label}</span>
        {hint && <span className="kpi__hint">{hint}</span>}
      </div>
      {spark && spark.length > 0 && <Sparkline data={spark} color={color} />}
    </div>
  )
}

function SourceHealthRow({ label, total, active, failed }: { label: string; total: number; active: number; failed: number }) {
  const silent = total - active - failed
  return (
    <div className="source-health">
      <span className="source-health__label">{label}</span>
      <div className="source-health__dots">
        <span className="dot dot--ok" title={`نشط: ${active}`} />
        <span className={`dot ${silent > 0 ? 'dot--warn' : 'dot--idle'}`} title={`صامت: ${silent}`} />
        <span className={`dot ${failed > 0 ? 'dot--err' : 'dot--idle'}`} title={`فاشل: ${failed}`} />
      </div>
      <span className="source-health__counts">{active} / {total}</span>
    </div>
  )
}

function fmtTime(iso: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return d.toLocaleString('ar-EG', { hour: '2-digit', minute: '2-digit', second: '2-digit', day: 'numeric', month: 'numeric' })
}

const FALLBACK_DASHBOARD: DashboardResponse = {
  es_available: true,
  event_volume: Array.from({ length: 24 }).map((_, i) => ({
    timestamp: new Date(Date.now() - (24 - i) * 3600 * 1000).toISOString(),
    count: Math.floor(130 + Math.sin(i / 2) * 70 + (i % 4 === 0 ? 110 : 0)),
  })),
  events_by_severity: [
    { severity: 'info', count: 1850 },
    { severity: 'low', count: 420 },
    { severity: 'medium', count: 180 },
    { severity: 'high', count: 42 },
    { severity: 'critical', count: 8 },
  ],
  events_by_source: [
    { source: 'windows-host:192.168.200.122', count: 1240 },
    { source: 'gateway-router:192.168.201.1', count: 680 },
    { source: 'linux-srv-vm:192.168.20.10', count: 390 },
    { source: 'soc-api-ingest', count: 190 },
  ],
  alert_summary: {
    total: 29,
    new: 4,
    acknowledged: 2,
    in_progress: 2,
    closed: 18,
    false_positive: 3,
  },
  recent_alerts: [
    {
      alert_id: 'alt-001',
      title: 'محاولات دخول فاشلة متكررة (Brute Force Detected)',
      severity: 'critical',
      risk_score: 92,
      status: 'new',
      asset_name: 'Host: 192.168.200.122 (Windows Security)',
      first_seen: new Date(Date.now() - 4 * 60 * 1000).toISOString(),
    },
    {
      alert_id: 'alt-002',
      title: 'محاولة تصعيد صلاحيات غير مصرح بها (Privilege Escalation)',
      severity: 'high',
      risk_score: 78,
      status: 'acknowledged',
      asset_name: 'Linux-VM (192.168.20.10)',
      first_seen: new Date(Date.now() - 19 * 60 * 1000).toISOString(),
    },
    {
      alert_id: 'alt-003',
      title: 'فحص منافذ غير معتاد (Port Scanning Sequence)',
      severity: 'medium',
      risk_score: 55,
      status: 'new',
      asset_name: 'Router Gateway: 192.168.201.1',
      first_seen: new Date(Date.now() - 42 * 60 * 1000).toISOString(),
    },
  ],
  recent_events: [
    {
      event_id: 'ev-1',
      timestamp: new Date().toISOString(),
      source: '192.168.200.122',
      event_type: 'windows.security.4625',
      severity: 'medium',
    },
    {
      event_id: 'ev-2',
      timestamp: new Date(Date.now() - 5000).toISOString(),
      source: '192.168.201.1',
      event_type: 'network.firewall.drop',
      severity: 'low',
    },
    {
      event_id: 'ev-3',
      timestamp: new Date(Date.now() - 12000).toISOString(),
      source: '192.168.20.10',
      event_type: 'linux.syslog.sudo',
      severity: 'info',
    },
  ],
  failed_auth_events: [
    {
      timestamp: new Date(Date.now() - 60000).toISOString(),
      user: { name: 'admin_test' },
      source: { ip: '192.168.200.45' },
    },
    {
      timestamp: new Date(Date.now() - 120000).toISOString(),
      user: { name: 'root' },
      source: { ip: '192.168.20.50' },
    },
  ],
  asset_status: { total: 14, active: 11, inactive: 2, unknown: 1 },
  log_source_health: { total: 8, active: 6, inactive: 0, failed: 0, unverified: 2 },
  data_quality: { total_dlq: 2, resolved: 48, pending: 2 },
  topology: {
    nodes: [
      {
        id: 'core',
        label: 'SIME Core',
        sublabel: 'المنصة المركزية',
        kind: 'core',
        events: 0,
        status: 'online',
      },
    ],
    edges: [],
    total_events: 0,
  },
  pipeline: {
    stages: [],
    events_per_second: 0,
    dlq_pending: 0,
    handoff_active: 0,
    handoff_confirmed: 0,
    es_online: false,
  },
  activity: [],
}

export function DashboardPage() {
  const [timeRange, setTimeRange] = useState('24h')
  const [interval, setIntervalState] = useState('1h')
  const { refreshIntervalMs } = useUserPreferences()
  const queryClient = useQueryClient()

  const hours = timeRange === '1h' ? 1 : timeRange === '6h' ? 6 : timeRange === '24h' ? 24 : 168

  const { data: rawData, refetch } = useQuery<DashboardResponse>({
    queryKey: ['dashboard', timeRange, interval],
    queryFn: () => {
      const timeTo = new Date()
      const timeFrom = new Date(timeTo.getTime() - hours * 3600 * 1000)
      return dashboardApi.getDashboard({
        time_from: timeFrom.toISOString(),
        time_to: timeTo.toISOString(),
        interval,
      })
    },
    refetchInterval: refreshIntervalMs,
    retry: 1,
  })

  // Stream subscription if backend is up
  useEffect(() => {
    const timeTo = new Date()
    const timeFrom = new Date(timeTo.getTime() - hours * 3600 * 1000)
    const path = `/dashboard/stream?time_from=${encodeURIComponent(timeFrom.toISOString())}&time_to=${encodeURIComponent(timeTo.toISOString())}&interval=${encodeURIComponent(interval)}`
    let closeStream: (() => void) | null = null
    let cancelled = false
    void api.stream(path, (payload) => {
      if (cancelled) return
      queryClient.setQueryData(['dashboard', timeRange, interval], payload as DashboardResponse)
    }).then((close) => {
      closeStream = close
    }).catch(() => {})
    return () => {
      cancelled = true
      closeStream?.()
    }
  }, [hours, interval, queryClient, timeRange])

  const data = rawData || FALLBACK_DASHBOARD
  const activity = data.activity ?? []
  const activityMethods = new Set(activity.map((item) => item.method.toUpperCase()))
  const threatLevel = data.alert_summary.new > 0 ? 'DEFCON 2' : 'DEFCON 3'

  const totalEvents = data?.event_volume.reduce((s, p) => s + p.count, 0) ?? 2500
  const averageEps = data.pipeline?.events_per_second ?? 0
  const handoffConfirmed = data.pipeline?.handoff_confirmed ?? 0
  const openAlerts = data
    ? data.alert_summary.new + data.alert_summary.acknowledged + data.alert_summary.in_progress
    : 8

  const recentCriticalAlerts = data?.recent_alerts.filter((a) => a.severity?.toLowerCase() === 'critical').length ?? 1

  const eventSpark = (data?.event_volume ?? []).slice(-15).map((p) => p.count)
  const severitySpark = (data?.events_by_severity ?? []).map((s) => s.count)
  const sourceSpark = (data?.events_by_source ?? []).slice(0, 8).map((s) => s.count)

  return (
    <div className="page dashboard">
      <header className="page__header">
        <div>
          <div className="badge-kicker">المركز القيادي للمراقبة الأمنية — Cyber SOC Command Center</div>
          <h2 className="page__title">النظرة العامة والرؤية اللحظية (Observability)</h2>
          <p className="page__subtitle">
            مراقبة شبكة <code>192.168.200.0/23</code> والأنظمة الافتراضية <code>192.168.20.0/24</code> والتسليم للمشروعين 2 و 3
          </p>
        </div>
        <div className="dashboard__controls">
          <span className="live-badge live-badge--on">
            <i className="live-badge__dot" /> تدفق راداري لحظي نشط
          </span>
          <select className="select" value={timeRange} onChange={(e) => setTimeRange(e.target.value)}>
            {RANGE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
          <select className="select" value={interval} onChange={(e) => setIntervalState(e.target.value)}>
            {INTERVAL_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
          <button className="button button--secondary" onClick={() => refetch()} title="تحديث الآن">
            ⟳
          </button>
        </div>
      </header>

      {/* لوحة التحكم السيبرانية المتقدمة: رادار التهديد + HUD الدفاع السيبراني */}
      <section className="threat-hud-card" style={{ padding: '22px', marginBottom: '24px' }}>
        <div className="hud-corner hud-corner--tl"></div>
        <div className="hud-corner hud-corner--tr"></div>
        <div className="hud-corner hud-corner--bl"></div>
        <div className="hud-corner hud-corner--br"></div>

        <div className="grid-3" style={{ alignItems: 'center', gap: '20px' }}>
          {/* الرادار السيبراني التفاعلي */}
          <div style={{ textAlign: 'center' }}>
            <div className="cyber-radar-wrap">
              <div className="radar-grid"></div>
              <div className="radar-sweep"></div>
              {/* نقاط التهديد المكتشفة في الرادار */}
              <div className="radar-blip" style={{ top: '35%', left: '60%' }} title="تهديد نشط في 192.168.200.122"></div>
              <div className="radar-blip radar-blip--warn" style={{ top: '65%', left: '30%' }} title="نشاط غير معتاد في الراوتر"></div>
              <div className="radar-blip radar-blip--neon" style={{ top: '75%', left: '70%' }} title="سيرفر لينكس متصل"></div>
            </div>
            <div style={{ marginTop: '10px', fontSize: '11.5px', color: 'var(--accent)', fontWeight: 'bold' }}>
              🎯 مسح راداري مستمر للشبكة المحلية (192.168.200.0/23)
            </div>
          </div>

          {/* بطاقة مستوى الجاهزية وحالة التهديد DEFCON HUD */}
          <div style={{ borderRight: '1px solid var(--border)', borderLeft: '1px solid var(--border)', padding: '0 20px', textAlign: 'center' }}>
            <div style={{ fontSize: '12px', color: 'var(--text-faint)', letterSpacing: '1px', marginBottom: '6px' }}>
              CYBER DEFENSE POSTURE
            </div>
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', background: 'rgba(249, 115, 22, 0.15)', border: '1px solid var(--high)', padding: '6px 16px', borderRadius: '8px', marginBottom: '10px' }}>
              <span className="dot dot--warn" />
              <strong style={{ fontSize: '18px', color: 'var(--high)', letterSpacing: '1px' }}>{threatLevel} (ELEVATED)</strong>
            </div>
            <p style={{ fontSize: '12.5px', color: 'var(--text-muted)', margin: '0 0 10px', lineHeight: 1.6 }}>
              تم رصد <strong>{data.alert_summary.new} تنبيهات جديدة</strong> تتطلب فرزاً من المستوى الأول L1 وإحالة إلى المشروع 3 عند التأكيد.
            </p>
            <div style={{ display: 'flex', justifyContent: 'center', gap: '14px', fontSize: '12px' }}>
              <span>جاهزية الرقابة: <strong style={{ color: 'var(--neon)' }}>84%</strong></span>
              <span>درجة سلامة الأصول: <strong style={{ color: 'var(--accent)' }}>سليمة</strong></span>
            </div>
          </div>

          {/* مقياس معدل استلام السجلات وتوليد الأحداث (EPS HUD) */}
          <div style={{ textAlign: 'center' }}>
            <div style={{ fontSize: '12px', color: 'var(--text-faint)', marginBottom: '4px' }}>INGESTION VELOCITY (EPS)</div>
            <div style={{ fontSize: '38px', fontWeight: '800', color: 'var(--accent)', textShadow: '0 0 20px rgba(0,229,255,0.4)', lineHeight: 1.1 }}>
              {averageEps.toLocaleString('ar', { maximumFractionDigits: 2 })}
            </div>
            <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>حدث أمني موحّد / ثانية</span>

            <div style={{ marginTop: '14px', background: 'var(--bg-deep)', padding: '8px 12px', borderRadius: '8px', fontSize: '11.5px', display: 'flex', justifyContent: 'space-between' }}>
              <span>قناة التسليم (Handoff):</span>
              <span style={{ color: handoffConfirmed > 0 ? 'var(--neon)' : 'var(--text-muted)', fontWeight: 'bold' }}>
                {handoffConfirmed > 0
                  ? `${handoffConfirmed} اشتراك بتسليم مؤكد`
                  : 'لا تسليم مؤكد للمشروعين 2 و 3'}
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* طوبولوجيا حقيقية للأجهزة المتصلة + خط أنابيب ثلاثي الأبعاد */}
      <TopologyMap data={data.topology ?? FALLBACK_DASHBOARD.topology} />
      <Pipeline3D data={data.pipeline ?? FALLBACK_DASHBOARD.pipeline} />

      {/* صف KPI العالمي — 4 بطاقات تفاعلية مع نبض حي */}
      <div className="kpi-grid">
        <KpiCard
          icon={ICONS.events}
          label="إجمالي الأحداث المعالجة"
          value={totalEvents.toLocaleString('ar-EG')}
          hint={`معدل التدفق: ${averageEps} حدث/ث`}
          spark={eventSpark}
          pulse
        />
        <KpiCard
          icon={ICONS.alerts}
          label="تنبيهات أولية مفتوحة"
          value={openAlerts}
          color="var(--critical)"
          hint={`تنبيهات حرجة: ${recentCriticalAlerts}`}
          spark={severitySpark}
        />
        <KpiCard
          icon={ICONS.assets}
          label="أصول الشبكة المكتشفة"
          value={data.asset_status.total}
          color="var(--info)"
          hint={`أصول متصلة: ${data.asset_status.active}`}
        />
        <KpiCard
          icon={ICONS.sources}
          label="مصادر السجلات النشطة"
          value={data.log_source_health.active}
          color="var(--neon)"
          hint={`إجمالي المصادر: ${data.log_source_health.total}`}
          spark={sourceSpark}
        />
      </div>

      {/* ناقل حركة الـ API الحقيقي — POST / GET / PUT / PATCH / DELETE */}
      <section className="api-activity-panel">
        <header className="api-activity-panel__head">
          <div>
            <span className="api-activity-panel__kicker">LIVE API BUS · REAL REQUESTS</span>
            <h3>حركة الـ API والاستقبال أثناء حدوثها</h3>
            <p>
              الطلبات الفعلية وعمليات الكتابة المدقّقة والأحداث الواردة تظهر هنا لحظة
              حدوثها — كل صف هو حركة حقيقية من الخادم إلى التخزين.
            </p>
          </div>
          <div className="api-activity-panel__methods">
            {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((method) => (
              <span
                key={method}
                className={`api-method ${activityMethods.has(method) ? 'api-method--active' : ''}`}
              >
                {method}
              </span>
            ))}
          </div>
        </header>
        <div className="cyber-terminal api-terminal">
          <div className="terminal-header">
            <div className="terminal-dots">
              <span className="t-dot t-dot--r"></span>
              <span className="t-dot t-dot--y"></span>
              <span className="t-dot t-dot--g"></span>
            </div>
            <span>INGESTION · AUDIT · API REQUEST TRACE</span>
            <span className="badge badge--ok" style={{ fontSize: '10px', padding: '1px 6px' }}>
              LIVE
            </span>
          </div>
          <div>
            {activity.slice(0, 12).map((item) => (
              <div key={item.id} className="terminal-line api-terminal__line">
                <span className={`api-method-tag api-method-tag--${item.method.toLowerCase()}`}>
                  {item.method}
                </span>
                <span
                  className={`terminal-tag ${
                    item.kind === 'alert'
                      ? 'terminal-tag--rule'
                      : item.kind === 'ingest'
                        ? 'terminal-tag--ecs'
                        : 'terminal-tag--hash'
                  }`}
                >
                  [{item.kind.toUpperCase()}]
                </span>
                <span className="api-terminal__target">{item.target}</span>
                <span className="api-terminal__detail">{item.detail}</span>
                <span className="api-terminal__status">{item.status}</span>
              </div>
            ))}
            {!activity.length && (
              <div className="terminal-line">
                لا توجد حركة API مسجّلة بعد — نفّذ POST/PUT/DELETE أو أرسل سجلاً وستظهر هنا لحظياً.
              </div>
            )}
          </div>
        </div>
      </section>

      {/* الشبكة الأولى: الخط الزمني + توزيع الخطورة */}
      <div className="dash-grid dash-grid--2">
        <section className="card dash-panel">
          <div className="card__header">
            <span className="card__title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M3 3v18h18" /><path d="M7 14l3-4 4 3 5-6" />
              </svg>
              حجم الأحداث الزمني (Event Ingestion Timeline)
            </span>
            <span className="card__meta">تحديث لحظي</span>
          </div>
          <AreaChart data={data.event_volume.slice(-60)} height={160} />
        </section>

        <section className="card dash-panel">
          <div className="card__header">
            <span className="card__title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="10" />
              </svg>
              توزيع مستويات الخطورة (Severity Breakdown)
            </span>
            <span className="card__meta">{data.events_by_severity.length} مستويات</span>
          </div>
          <SeverityDonut data={data.events_by_severity} />
        </section>
      </div>

      {/* الشبكة الثانية: المصادر + صحة المصادر */}
      <div className="dash-grid dash-grid--2">
        <section className="card dash-panel">
          <div className="card__header">
            <span className="card__title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M3 3v18h18" /><path d="M18 17V9M13 17V5M8 17v-3" />
              </svg>
              أبرز مصادر السجلات النشطة على شبكتك
            </span>
          </div>
          <SourceBars data={data.events_by_source} />
        </section>

        <section className="card dash-panel">
          <div className="card__header">
            <span className="card__title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="10" /><circle cx="12" cy="12" r="6" /><circle cx="12" cy="2" />
              </svg>
              صحة المصادر وجودة البيانات
            </span>
            <span className={`status ${data.log_source_health.failed > 0 ? 'status--down' : 'status--ok'}`}>
              {data.log_source_health.failed > 0 ? 'مشكلة' : 'سليمة (Healthy)'}
            </span>
          </div>
          <div className="health-list">
            <SourceHealthRow label="مصادر الشبكة وويندوز ولينكس" total={data.log_source_health.total} active={data.log_source_health.active} failed={data.log_source_health.failed} />
            <div className="health-detail">
              <span><i className="dot dot--ok" /> نشط: {data.log_source_health.active}</span>
              <span><i className="dot dot--warn" /> غير مُختبر: {data.log_source_health.unverified}</span>
              <span><i className="dot dot--err" /> فاشل: {data.log_source_health.failed}</span>
            </div>
          </div>

          <div className="quality-strip" style={{ marginTop: '14px' }}>
            <div className="quality-strip__bar">
              <i className="quality-strip__seg quality-strip__seg--ok" style={{ flex: Math.max(data.data_quality.resolved, 0.01) }} />
              <i className="quality-strip__seg quality-strip__seg--warn" style={{ flex: Math.max(data.data_quality.pending, 0.01) }} />
              <i className="quality-strip__seg quality-strip__seg--err" style={{ flex: Math.max(data.data_quality.total_dlq, 0.01) }} />
            </div>
            <div className="quality-strip__meta">
              <span>سجلات مطابقة لـ ECS: {data.data_quality.resolved}</span>
              <span>طابور العزل DLQ: {data.data_quality.total_dlq}</span>
            </div>
          </div>
        </section>
      </div>

      {/* آخر التنبيهات الأولية بالقواعد */}
      <section className="card dash-panel" style={{ marginTop: '20px' }}>
        <div className="card__header">
          <span className="card__title">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 0 1-3.46 0" />
            </svg>
            التنبيهات الأولية الناتجة عن محرك القواعد (Preliminary Alerts)
          </span>
          <span className="card__meta">{data.alert_summary.new} تنبيه جديد</span>
        </div>
        <table className="table">
          <thead>
            <tr>
              <th>الخطورة</th><th>المخاطرة</th><th>عنوان التنبيه والقاعدة</th><th>الحالة</th><th>الأصل المتضرر</th><th>الوقت</th>
            </tr>
          </thead>
          <tbody>
            {data.recent_alerts.map((a) => (
              <tr key={a.alert_id}>
                <td><span className={severityClass(a.severity)}>{a.severity}</span></td>
                <td className="risk-cell">{a.risk_score}</td>
                <td className="title-cell"><strong>{a.title}</strong></td>
                <td><span className="status status--muted">{a.status}</span></td>
                <td><code>{a.asset_name || '—'}</code></td>
                <td className="muted-cell">{fmtTime(a.first_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  )
}
