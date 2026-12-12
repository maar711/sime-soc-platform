import { useMutation, useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'

import {
  discoveryApi,
  type DiscoveredHost,
  type DiscoveryScanResult,
} from '../lib/discoveryApi'
import { sourcesApi } from '../lib/sourcesApi'

const DEVICE_LABELS: Record<string, string> = {
  windows: 'جهاز Windows',
  linux_server: 'خادم Linux',
  mikrotik: 'MikroTik',
  network_device: 'جهاز شبكة',
  firewall: 'جدار حماية',
  web_server: 'خادم ويب',
  dns: 'خادم DNS',
  dhcp: 'خادم DHCP',
  vpn: 'خدمة VPN',
  syslog_collector: 'مستقبِل سجلات',
  unknown: 'غير معروف',
}

const METHOD_LABELS: Record<string, string> = {
  install_sime_agent: 'تثبيت وكيل SIME',
  install_sime_agent_or_syslog: 'وكيل SIME أو Syslog',
  install_sime_agent_or_filebeat: 'وكيل SIME أو Filebeat',
  syslog_push: 'إرسال Syslog',
  syslog_push_or_agent: 'Syslog أو وكيل',
  filebeat_or_syslog: 'Filebeat أو Syslog',
  manual: 'تهيئة يدوية',
}

const PUSH_SOURCE_TYPES = new Set([
  'network_device',
  'firewall',
  'dns',
  'dhcp',
  'vpn',
  'application',
  'web_server',
  'unknown',
])

interface OnboardedSource {
  name: string
  port: number | null
  protocol: string
  collector: string
  endpoint: string | null
}

function formatNumber(value: number): string {
  return new Intl.NumberFormat('ar').format(value)
}

function portSummary(host: DiscoveredHost): string {
  if (!host.open_ports.length) return '—'
  return host.open_ports
    .map((port) => `${port}/${host.services[String(port)] ?? 'tcp'}`)
    .join('، ')
}

function ScanSummary({ result }: { result: DiscoveryScanResult }) {
  return (
    <section className="summary">
      <div className="summary__item">
        <span className="summary__label">النطاق المفحوص</span>
        <span className="summary__value mono-cell">{result.cidr}</span>
      </div>
      <div className="summary__item">
        <span className="summary__label">أجهزة مفحوصة</span>
        <span className="summary__value">{formatNumber(result.scanned_hosts)}</span>
      </div>
      <div className="summary__item">
        <span className="summary__label">أجهزة مستجيبة</span>
        <span className="summary__value">{formatNumber(result.discovered)}</span>
      </div>
      <div className="summary__item">
        <span className="summary__label">منافذ مفتوحة</span>
        <span className="summary__value">{formatNumber(result.open_ports_total)}</span>
      </div>
      <div className="summary__item">
        <span className="summary__label">مدة الفحص</span>
        <span className="summary__value">{formatNumber(result.duration_ms)} ms</span>
      </div>
      <div className="summary__item">
        <span className="summary__label">استقبال Syslog</span>
        <span className="summary__value mono-cell">
          {result.platform_syslog.host ?? '—'}:{result.platform_syslog.udp_port}/UDP
        </span>
      </div>
    </section>
  )
}

export function DiscoveryPage() {
  const localQuery = useQuery({
    queryKey: ['discovery', 'local'],
    queryFn: discoveryApi.local,
    staleTime: 5 * 60 * 1000,
  })
  const [cidr, setCidr] = useState('')
  const [cidrTouched, setCidrTouched] = useState(false)
  const [includeIcmp, setIncludeIcmp] = useState(true)
  const [result, setResult] = useState<DiscoveryScanResult | null>(null)
  const [copied, setCopied] = useState(false)
  const [onboarded, setOnboarded] = useState<Record<string, OnboardedSource>>({})
  const [onboardError, setOnboardError] = useState<string | null>(null)

  useEffect(() => {
    if (!cidrTouched && localQuery.data?.default_cidr) {
      setCidr(localQuery.data.default_cidr)
    }
  }, [cidrTouched, localQuery.data?.default_cidr])

  const scanMutation = useMutation({
    mutationFn: () =>
      discoveryApi.scan({
        cidr: cidr || undefined,
        include_icmp: includeIcmp,
        resolve_names: true,
        max_duration_sec: 180,
      }),
    onSuccess: (data) => {
      setResult(data)
      setCopied(false)
    },
  })

  const onboardMutation = useMutation({
    mutationFn: (host: DiscoveredHost) =>
      sourcesApi.quickCreate({
        name: `${host.hostname ?? host.ip} — ${DEVICE_LABELS[host.device_type] ?? host.device_type}`.slice(0, 128),
        endpoint: PUSH_SOURCE_TYPES.has(host.source_type)
          ? host.ip
          : (host.hostname ?? host.ip),
        source_type: host.source_type,
        environment: 'production',
        tags: ['discovered', host.device_type, host.ip],
        notes: [
          'أُضيف من ماسح الشبكة.',
          `النوع: ${DEVICE_LABELS[host.device_type] ?? host.device_type}.`,
          `طريقة الجمع: ${METHOD_LABELS[host.collection_method] ?? host.collection_method}.`,
          `المنافذ: ${portSummary(host)}.`,
        ].join(' ').slice(0, 1000),
      }),
    onSuccess: (source, host) => {
      setOnboardError(null)
      setOnboarded((previous) => ({
        ...previous,
        [host.ip]: {
          name: source.name,
          port: source.port,
          protocol: source.protocol,
          collector: source.collector_type,
          endpoint: source.endpoint,
        },
      }))
    },
    onError: (error) => {
      const message = error instanceof Error ? error.message : 'تعذّر تسجيل المصدر.'
      setOnboardError(message)
    },
  })

  const syslogTarget = result?.platform_syslog.host
    ? `${result.platform_syslog.host}:${result.platform_syslog.udp_port}/UDP`
    : localQuery.data?.syslog_host
      ? `${localQuery.data.syslog_host}:514/UDP`
      : '<platform-ip>:514/UDP'

  async function copySyslogTarget() {
    try {
      await navigator.clipboard.writeText(syslogTarget)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch {
      setCopied(false)
    }
  }

  return (
    <div className="page">
      <header className="page__header">
        <div>
          <div className="badge-kicker">اكتشاف الشبكة قبل تهيئة المصادر</div>
          <h2 className="page__title">ماسح أجهزة الشبكة</h2>
          <p className="page__subtitle">
            فحص TCP للقراءة فقط على نطاق الشبكة، مع محاولة تحديد نوع كل جهاز وطريقة جمعه.
          </p>
        </div>
        <div className="dashboard__controls">
          <span className={`live-badge ${result ? 'live-badge--on' : 'live-badge--off'}`}>
            <i className="live-badge__dot" />
            {result ? `${result.discovered} جهاز مستجيب` : 'لم يُنفَّذ فحص بعد'}
          </span>
        </div>
      </header>

      <section className="card">
        <div className="card__header">
          <h3 className="card__title">نطاق الفحص وإعداداته</h3>
          <span className="badge badge--info">TCP Connect · قراءة فقط</span>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '12px', alignItems: 'flex-end' }}>
          <div className="form__field" style={{ minWidth: '260px', flex: '1 1 260px' }}>
            <label className="form__label" htmlFor="discovery-cidr">النطاق (CIDR)</label>
            <input
              id="discovery-cidr"
              className="input mono-cell"
              value={cidr}
              onChange={(event) => {
                setCidrTouched(true)
                setCidr(event.target.value)
              }}
              placeholder="192.168.200.0/23"
              dir="ltr"
            />
          </div>
          <label className="form__label" style={{ display: 'flex', alignItems: 'center', gap: '8px', paddingBottom: '8px' }}>
            <input
              type="checkbox"
              checked={includeIcmp}
              onChange={(event) => setIncludeIcmp(event.target.checked)}
            />
            إضافة Ping لالتقاط الأجهزة التي لا تفتح منافذ TCP
          </label>
          <button
            type="button"
            className="button button--primary"
            onClick={() => scanMutation.mutate()}
            disabled={scanMutation.isPending || !cidr.trim()}
          >
            {scanMutation.isPending ? 'جارٍ الفحص…' : 'فحص الشبكة الآن'}
          </button>
        </div>
        <p className="muted-cell" style={{ marginBottom: 0 }}>
          المنافذ الافتراضية: الإدارة، SSH/Telnet، SMB/RDP، DNS، OpenVPN، قواعد البيانات،
          ومنافذ مستقبِلات السجلات. الفحص لا يسجّل الدخول إلى أي جهاز.
        </p>
      </section>

      {scanMutation.isError && (
        <div className="notice notice--error" style={{ marginTop: '16px' }}>
          تعذّر تنفيذ الفحص: {scanMutation.error instanceof Error ? scanMutation.error.message : 'خطأ غير معروف'}
        </div>
      )}

      {result && (
        <>
          <ScanSummary result={result} />

          <div className="notice notice--info" style={{ marginTop: '16px' }}>
            <strong>الاكتشاف وحده لا يجمع السجلات.</strong>{' '}
            لجمع سجلات الجدار الحماية أو VPN أو DNS أو DHCP أو Switch/Router، اضبط الجهاز ليرسل
            Syslog إلى <code dir="ltr">{syslogTarget}</code> أو 601/TCP. أجهزة Windows/Linux
            تحتاج تثبيت وكيل SIME أو إرسال rsyslog/Filebeat.
            <div style={{ marginTop: '8px' }}>
              <button type="button" className="button button--secondary" onClick={() => void copySyslogTarget()}>
                {copied ? 'تم النسخ' : 'نسخ عنوان استقبال Syslog'}
              </button>
            </div>
          </div>

          {result.truncated && (
            <div className="notice notice--warning" style={{ marginTop: '16px' }}>
              تم اقتصاص النطاق عند الحد الأقصى؛ صغّر النطاق أو ارفع الحد لعرض كل الأجهزة.
            </div>
          )}

          {onboardError && (
            <div className="notice notice--error" style={{ marginTop: '16px' }}>
              {onboardError}
            </div>
          )}

          {Object.keys(onboarded).length > 0 && (
            <div className="notice notice--success" style={{ marginTop: '16px' }}>
              <strong>تم تسجيل المصدر.</strong>{' '}
              {Object.entries(onboarded)
                .map(([ip, source]) => `${ip} → ${source.collector}:${source.port}/${source.protocol}`)
                .join(' • ')}
              <div style={{ marginTop: '8px' }}>
                لن تبدأ الأحداث تلقائياً: يجب أن يرسل جهاز الشبكة/الجدار/VPN/DNS/DHCP
                سجلاته إلى <code dir="ltr">{syslogTarget}</code> أو 601/TCP، أو أن يتصل
                وكيل SIME/Wazuh من الأجهزة الطرفية والخوادم. عند وصول أول حدث سيظهر
                المصدر نشطاً في صفحة المصادر ويُربط الحدث به تلقائياً.
              </div>
            </div>
          )}

          <section className="card" style={{ marginTop: '18px' }}>
            <div className="card__header">
              <h3 className="card__title">الأجهزة المكتشفة ونوعها</h3>
              <span className="badge badge--info">{result.hosts.length} جهاز</span>
            </div>
            <div className="table-scroll">
              <table className="table table--compact">
                <thead>
                  <tr>
                    <th>IP</th>
                    <th>اسم الجهاز</th>
                    <th>نوع الجهاز</th>
                    <th>عائلة المصدر</th>
                    <th>طريقة الجمع</th>
                    <th>منفذ الاستقبال</th>
                    <th>المنافذ المفتوحة</th>
                    <th>ملاحظات التهيئة</th>
                    <th>تسجيل كمصدر</th>
                  </tr>
                </thead>
                <tbody>
                  {result.hosts.map((host) => (
                    <tr key={host.ip}>
                      <td className="mono-cell" dir="ltr">{host.ip}</td>
                      <td dir="ltr">{host.hostname ?? '—'}</td>
                      <td>
                        <span className="badge badge--info">
                          {DEVICE_LABELS[host.device_type] ?? host.device_type}
                        </span>
                      </td>
                      <td className="mono-cell">{host.source_type}</td>
                      <td>{METHOD_LABELS[host.collection_method] ?? host.collection_method}</td>
                      <td className="mono-cell" dir="ltr">
                        {host.collector_port
                          ? `${host.collector_type}:${host.collector_port}/${host.collector_protocol}`
                          : '—'}
                      </td>
                      <td className="mono-cell" dir="ltr">{portSummary(host)}</td>
                      <td className="muted-cell">
                        {host.notes.length ? (
                          <ul style={{ margin: 0, paddingRight: '16px' }}>
                            {host.notes.map((note) => <li key={note}>{note}</li>)}
                          </ul>
                        ) : '—'}
                      </td>
                      <td>
                        {onboarded[host.ip] ? (
                          <div>
                            <span className="status status--ok">مضاف</span>
                            <div className="muted-cell mono-cell" dir="ltr">
                              {onboarded[host.ip].collector}:{onboarded[host.ip].port}/
                              {onboarded[host.ip].protocol}
                            </div>
                          </div>
                        ) : (
                          <button
                            type="button"
                            className="button button--secondary"
                            onClick={() => onboardMutation.mutate(host)}
                            disabled={
                              onboardMutation.isPending &&
                              onboardMutation.variables?.ip === host.ip
                            }
                          >
                            {onboardMutation.isPending &&
                            onboardMutation.variables?.ip === host.ip
                              ? 'جارٍ الإضافة…'
                              : 'إضافة كمصدر'}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {result.hosts.length === 0 && (
                    <tr>
                      <td colSpan={9} className="table__empty">
                        لم يُعثر على أجهزة مستجيبة. جرّب تمكين Ping أو التحقق من النطاق والجدار الناري.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <p className="muted-cell" style={{ marginTop: '10px', marginBottom: 0 }}>
              «منفذ الاستقبال» هو المنفذ الذي تستمع عليه المنصة (syslog-ng أو وكيل SIME)،
              وليس منفذاً مفتوحاً على الجهاز المكتشف. أجهزة الشبكة ترسل إليه ولا تستمع عليه.
            </p>
          </section>
        </>
      )}
    </div>
  )
}
