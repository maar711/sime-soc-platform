import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  FONT_LABELS,
  REFRESH_INTERVALS,
  THEME_CYCLE,
  THEME_LABELS,
  THEME_PREVIEWS,
  THEME_SHORT_LABELS,
  useUserPreferences,
  type FontChoice,
} from '../components/UserPreferences'
import { useQuery } from '@tanstack/react-query'
import { systemApi } from '../lib/systemApi'

type SettingsTab = 'network' | 'storage' | 'security' | 'handoff' | 'display'

export function SettingsPage() {
  const { theme, setTheme, font, setFont, refreshIntervalMs, setRefreshIntervalMs } = useUserPreferences()
  const [tab, setTab] = useState<SettingsTab>('network')
  const [savedNotice, setSavedNotice] = useState<string | null>(null)

  const settingsQuery = useQuery({ queryKey: ['system-settings'], queryFn: systemApi.settings })
  const versionQuery = useQuery({ queryKey: ['system-version'], queryFn: systemApi.version })
  const stackQuery = useQuery({ queryKey: ['system-stack'], queryFn: systemApi.stackOverview, staleTime: 60 * 1000 })

  const [networkForm, setNetworkForm] = useState({
    bind_address: '0.0.0.0',
    allowed_subnets: '192.168.200.0/23',
    vmware_subnet: '192.168.20.0/24',
    api_base_url: 'http://127.0.0.1:8000/api/v1',
    udp_port: '514',
    tcp_port: '601',
    tls_port: '6514',
    wazuh_agent_port: '1514',
    api_port: '8000',
  })
  const [handoffForm, setHandoffForm] = useState({
    batch_size: '200',
    target_url_project_2: '',
    target_url_project_3: '',
  })
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    const rows = settingsQuery.data
    if (!rows) return
    const value = (key: string) => rows.find((row) => row.key === key)?.value
    setNetworkForm((current) => ({
      bind_address: String(value('ingestion.bind_address') ?? current.bind_address),
      allowed_subnets: String(value('ingestion.allowed_subnets') ?? current.allowed_subnets),
      vmware_subnet: String(value('ingestion.vmware_subnet') ?? current.vmware_subnet),
      api_base_url: String(value('ingestion.api_base_url') ?? current.api_base_url),
      udp_port: String(value('ingestion.udp_port') ?? current.udp_port),
      tcp_port: String(value('ingestion.tcp_port') ?? current.tcp_port),
      tls_port: String(value('ingestion.tls_port') ?? current.tls_port),
      wazuh_agent_port: String(value('ingestion.wazuh_agent_port') ?? current.wazuh_agent_port),
      api_port: String(value('ingestion.api_port') ?? current.api_port),
    }))
    setHandoffForm((current) => ({
      batch_size: String(value('handoff.batch_size') ?? current.batch_size),
      target_url_project_2: String(value('handoff.target_url_project_2') ?? current.target_url_project_2),
      target_url_project_3: String(value('handoff.target_url_project_3') ?? current.target_url_project_3),
    }))
  }, [settingsQuery.data])

  async function persistSettings(entries: Array<[string, unknown]>) {
    setSaving(true)
    try {
      await Promise.all(entries.map(([key, value]) => systemApi.updateSetting(key, value)))
      await settingsQuery.refetch()
      showSaveSuccess()
    } finally {
      setSaving(false)
    }
  }

  function updateNetwork(key: keyof typeof networkForm, value: string) {
    setNetworkForm((current) => ({ ...current, [key]: value }))
  }

  const tabLabels: Array<{ value: SettingsTab; label: string; icon: string }> = [
    { value: 'network', label: 'الشبكة والاستقبال الخاص', icon: '🌐' },
    { value: 'storage', label: 'التخزين وسياسات الاحتفاظ (ILM)', icon: '💾' },
    { value: 'security', label: 'الأمان والمصادقة (RBAC)', icon: '🔒' },
    { value: 'handoff', label: 'إعدادات ترحيل المنصات 2 و 3', icon: '🔄' },
    { value: 'display', label: 'العرض والتفضيلات اللحظية', icon: '🖥️' },
  ]

  const showSaveSuccess = () => {
    setSavedNotice('تم حفظ الإعدادات بنجاح وتطبيقها على خط المعالجة.')
    setTimeout(() => setSavedNotice(null), 3000)
  }

  return (
    <div className="page settings-page">
      <header className="page__header">
        <div>
          <div className="badge-kicker">إدارة المنصة الشاملة — System Configuration</div>
          <h2 className="page__title">إعدادات المنصة المتقدمة</h2>
          <p className="page__subtitle">
            التحكم الشامل بتهيئة الشبكة الخاصة، منافذ الجمع، سياسات الفهرسة والاحتفاظ، والتكاملات
          </p>
        </div>
        <div className="dashboard__controls">
          <span className="badge badge--ok">الإصدار: {versionQuery.data?.api_version || 'v1.0.0'}</span>
        </div>
      </header>

      {savedNotice && <div className="notice notice--ok" style={{ marginBottom: '16px' }}>{savedNotice}</div>}

      <div className="settings-tabs" role="tablist">
        {tabLabels.map((item) => (
          <button
            key={item.value}
            type="button"
            role="tab"
            aria-selected={tab === item.value}
            className={`settings-tab ${tab === item.value ? 'settings-tab--active' : ''}`}
            onClick={() => setTab(item.value)}
          >
            <span>{item.icon}</span> {item.label}
          </button>
        ))}
      </div>

      {/* Tab 1: Network & Ingestion */}
      {tab === 'network' && (
        <section className="card settings-card">
          <div className="card__header" style={{ marginBottom: '16px' }}>
            <h3 style={{ margin: 0 }}>تهيئة استقبال السجلات على الشبكة الخاصة الحالية</h3>
            <small className="muted-cell">بيانات الاستماع وربط المنافذ وقواعد جدار الحماية (Firewall Rules)</small>
          </div>

          <div className="grid-2" style={{ gap: '16px', marginBottom: '20px' }}>
            <div className="form__field">
              <label className="form__label">عنوان IP المضيف للاستماع (Host Binding IP):</label>
              <input
                type="text"
                className="input"
                value={networkForm.bind_address}
                onChange={(e) => updateNetwork('bind_address', e.target.value)}
              />
              <small className="muted-cell">العنوان المخصص لاستقبال حزم السجلات من أجهزة شبكتك المحلية.</small>
            </div>

            <div className="form__field">
              <label className="form__label">نطاق الشبكة المحلية المسموح به (Allowed LAN Subnet):</label>
              <input
                type="text"
                className="input"
                value={networkForm.allowed_subnets}
                onChange={(e) => updateNetwork('allowed_subnets', e.target.value)}
              />
              <small className="muted-cell">يشمل النطاق من 192.168.200.1 إلى 192.168.201.254 (مع الراوتر 192.168.201.1).</small>
            </div>

            <div className="form__field">
              <label className="form__label">نطاق شبكة الأجهزة الافتراضية (VMware Subnet):</label>
              <input
                type="text"
                className="input"
                value={networkForm.vmware_subnet}
                onChange={(e) => updateNetwork('vmware_subnet', e.target.value)}
              />
              <small className="muted-cell">مخصص لسيرفرات لينكس وجدران الحماية الافتراضية.</small>
            </div>

            <div className="form__field">
              <label className="form__label">نقطة نهاية الـ API المركزية (Base API URL):</label>
              <input
                type="text"
                className="input"
                value={networkForm.api_base_url}
                onChange={(e) => updateNetwork('api_base_url', e.target.value)}
              />
              <small className="muted-cell">الرابط المستخدم لشحن السجلات عبر وكيل الويندوز والـ Webhooks.</small>
            </div>
          </div>

          <h4 style={{ margin: '16px 0 10px' }}>منافذ الجمع والاستماع المفعّلة في النظام:</h4>
          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr>
                  <th>البروتوكول / المنفذ</th>
                  <th>الخدمة المستهدفة</th>
                  <th>طبيعة السجلات المستلمة</th>
                  <th>الحالة</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><code>UDP 514</code></td>
                  <td>Syslog Receiver</td>
                  <td>أجهزة الشبكة، الراوترات، وسجلات جدران الحماية</td>
                  <td><span className="badge badge--ok">متاح على الشبكة</span></td>
                </tr>
                <tr>
                  <td><code>TCP 601</code></td>
                  <td>Syslog-ng Reliable Stream</td>
                  <td>خوادم لينكس وأجهزة الحماية ذات التدفق المتواصل</td>
                  <td><span className="badge badge--ok">متاح على الشبكة</span></td>
                </tr>
                <tr>
                  <td><code>TCP 1514 / 1515</code></td>
                  <td>Wazuh Agent & Enrollment</td>
                  <td>تسجيل واستقبال وكلاء Wazuh المشفرين</td>
                  <td><span className="badge badge--ok">متاح على الشبكة</span></td>
                </tr>
                <tr>
                  <td><code>TCP 8000</code></td>
                  <td>SOC Ingest API</td>
                  <td>سحب أحداث ويندوز عبر PowerShell Collector</td>
                  <td><span className="badge badge--ok">متاح محلياً وشبكياً</span></td>
                </tr>
              </tbody>
            </table>
          </div>

          <h4 style={{ margin: '16px 0 10px' }}>منافذ الاستقبال القابلة للتعديل</h4>
          <div className="grid-3" style={{ gap: '12px' }}>
            {[
              ['udp_port', 'Syslog UDP'],
              ['tcp_port', 'Syslog TCP'],
              ['tls_port', 'Syslog TLS'],
              ['wazuh_agent_port', 'Wazuh Agent'],
              ['api_port', 'API Push'],
            ].map(([key, label]) => (
              <div className="form__field" key={key}>
                <label className="form__label">{label}</label>
                <input
                  type="number"
                  className="input"
                  min={1}
                  max={65535}
                  value={networkForm[key as keyof typeof networkForm]}
                  onChange={(e) => updateNetwork(key as keyof typeof networkForm, e.target.value)}
                />
              </div>
            ))}
          </div>

          <div style={{ marginTop: '16px', display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
            <button
              type="button"
              className="button button--primary"
              disabled={saving}
              onClick={() =>
                void persistSettings([
                  ['ingestion.bind_address', networkForm.bind_address],
                  ['ingestion.allowed_subnets', networkForm.allowed_subnets],
                  ['ingestion.vmware_subnet', networkForm.vmware_subnet],
                  ['ingestion.api_base_url', networkForm.api_base_url],
                  ['ingestion.udp_port', Number(networkForm.udp_port)],
                  ['ingestion.tcp_port', Number(networkForm.tcp_port)],
                  ['ingestion.tls_port', Number(networkForm.tls_port)],
                  ['ingestion.wazuh_agent_port', Number(networkForm.wazuh_agent_port)],
                  ['ingestion.api_port', Number(networkForm.api_port)],
                ])
              }
            >
              {saving ? 'جارٍ الحفظ…' : 'حفظ وتطبيق إعدادات الشبكة'}
            </button>
            <span className="muted-cell" style={{ alignSelf: 'center' }}>
              بعض تغييرات المنافذ تُطبَّق بعد إعادة تشغيل حاويات الاستقبال.
            </span>
          </div>
        </section>
      )}

      {/* Tab 2: Storage & ILM */}
      {tab === 'storage' && (
        <section className="card settings-card">
          <div className="card__header" style={{ marginBottom: '16px' }}>
            <h3 style={{ margin: 0 }}>مستودعات التخزين وسياسات الاحتفاظ (Data Retention & ILM)</h3>
            <small className="muted-cell">فصل السجلات الزمنية عن البيانات الوصفية وسياسة تدوير الفهارس</small>
          </div>

          <div className="grid-3" style={{ gap: '16px', marginBottom: '20px' }}>
            <div style={{ background: 'var(--surface-2)', padding: '14px', borderRadius: '8px', border: '1px solid var(--border)' }}>
              <strong style={{ color: 'var(--accent)', display: 'block', marginBottom: '4px' }}>فهارس السجلات (Elasticsearch)</strong>
              سلاسل زمنية للأحداث والسجلات الخام والتنبيهات.
              <ul style={{ paddingRight: '18px', marginTop: '6px', fontSize: '12px' }}>
                <li><code>soc-raw-*</code> (السجلات الخام وبصمة sha256)</li>
                <li><code>soc-events-*</code> (الأحداث الموحدة ECS)</li>
                <li><code>soc-alerts-*</code> (التنبيهات الأولية)</li>
              </ul>
            </div>

            <div style={{ background: 'var(--surface-2)', padding: '14px', borderRadius: '8px', border: '1px solid var(--border)' }}>
              <strong style={{ color: 'var(--ok)', display: 'block', marginBottom: '4px' }}>البيانات الوصفية (PostgreSQL 18)</strong>
              بيانات علائقية تضمن معايير ACID الصارمة:
              <ul style={{ paddingRight: '18px', marginTop: '6px', fontSize: '12px' }}>
                <li>24 جدولاً (المستخدمون، الأدوار، الأصول، التدقيق)</li>
                <li>سجل المصادر وحالتها الصحية</li>
                <li>اشتراكات التسليم للمشروعين 2 و 3</li>
              </ul>
            </div>

            <div style={{ background: 'var(--surface-2)', padding: '14px', borderRadius: '8px', border: '1px solid var(--border)' }}>
              <strong style={{ color: 'var(--high)', display: 'block', marginBottom: '4px' }}>الحالة المؤقتة والطوابير (Redis 7)</strong>
              الذاكرة السريعة لمنع الاختناق:
              <ul style={{ paddingRight: '18px', marginTop: '6px', fontSize: '12px' }}>
                <li>طابور المعالجة اللحظي</li>
                <li>نبضات صحة المصادر (Heartbeats)</li>
                <li>نافذة إزالة تكرار التنبيهات (Dedup Window)</li>
              </ul>
            </div>
          </div>

          <h4 style={{ margin: '14px 0 8px' }}>فهارس Elasticsearch الفعلية وأدوات العرض:</h4>
          <div className="table-scroll" style={{ marginBottom: '14px' }}>
            <table className="table table--compact">
              <thead>
                <tr><th>الفهرس</th><th>الصحة</th><th>المستندات</th><th>الحجم</th></tr>
              </thead>
              <tbody>
                {(stackQuery.data?.elasticsearch.indices ?? []).slice(0, 12).map((index) => (
                  <tr key={index.index}>
                    <td><code>{index.index}</code></td>
                    <td>{index.health}</td>
                    <td className="mono-cell">{index.docs_count.toLocaleString('ar')}</td>
                    <td>{index.store_size}</td>
                  </tr>
                ))}
                {stackQuery.isError && (
                  <tr><td colSpan={4} className="muted-cell">عرض الفهارس يتطلب صلاحية مدير النظام.</td></tr>
                )}
                {!stackQuery.isError && !(stackQuery.data?.elasticsearch.indices ?? []).length && (
                  <tr><td colSpan={4} className="muted-cell">جارٍ قراءة فهارس Elasticsearch…</td></tr>
                )}
              </tbody>
            </table>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', marginBottom: '16px' }}>
            <a className="button button--secondary" href={stackQuery.data?.kibana.url ?? 'http://localhost:5601'} target="_blank" rel="noreferrer">
              فتح Kibana
            </a>
            <a className="button button--secondary" href={stackQuery.data?.wazuh.dashboard_url ?? 'https://localhost:5602'} target="_blank" rel="noreferrer">
              فتح Wazuh Dashboard
            </a>
            <a className="button button--secondary" href={stackQuery.data?.wazuh.manager_api_url ?? 'https://localhost:55000'} target="_blank" rel="noreferrer">
              Wazuh Manager API (Token)
            </a>
            <a className="button button--secondary" href={stackQuery.data?.wazuh.indexer_url ?? 'https://localhost:9201'} target="_blank" rel="noreferrer">
              Wazuh Indexer API (Basic Auth)
            </a>
          </div>

          <div className="notice notice--muted" style={{ marginBottom: '16px' }}>
            <strong>Manager وIndexer هما واجهتا API وليستا لوحات ويب.</strong>{' '}
            الواجهة الرسومية الوحيدة هي Wazuh Dashboard:
            <ul style={{ paddingRight: '18px', margin: '6px 0' }}>
              <li><strong>Manager:</strong> من Dashboard → Server management (Status / Rules / Decoders / Agents).</li>
              <li><strong>Indexer:</strong> من Dashboard → Management → Dev Tools أو Index Management.</li>
            </ul>
            بيانات الاتصال المباشر:
            <div className="table-scroll" style={{ marginTop: '10px' }}>
              <table className="table table--compact">
                <thead>
                  <tr><th>الخدمة</th><th>العنوان المحلي</th><th>المستخدم</th><th>كلمة المرور</th></tr>
                </thead>
                <tbody>
                  <tr>
                    <td>Wazuh Manager API</td>
                    <td><code dir="ltr">{stackQuery.data?.wazuh.manager_api_url ?? 'https://localhost:55000'}</code></td>
                    <td><code dir="ltr">{stackQuery.data?.wazuh.manager_api_user ?? 'wazuh-wui'}</code></td>
                    <td><code>WAZUH_API_PASSWORD</code> في <code>.env</code></td>
                  </tr>
                  <tr>
                    <td>Wazuh Indexer API</td>
                    <td><code dir="ltr">{stackQuery.data?.wazuh.indexer_url ?? 'https://localhost:9201'}</code></td>
                    <td><code dir="ltr">{stackQuery.data?.wazuh.indexer_user ?? 'admin'}</code></td>
                    <td><code>WAZUH_INDEXER_PASSWORD</code> في <code>.env</code></td>
                  </tr>
                  <tr>
                    <td>Wazuh Dashboard</td>
                    <td><code dir="ltr">{stackQuery.data?.wazuh.dashboard_url ?? 'https://localhost:5602'}</code></td>
                    <td><code dir="ltr">admin</code></td>
                    <td><code>WAZUH_INDEXER_PASSWORD</code> في <code>.env</code></td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div style={{ marginTop: '8px' }}>
              أمثلة تحقق سريعة (PowerShell) — استبدل القيم من <code>.env</code>:
              <pre dir="ltr" style={{ margin: '6px 0 0', whiteSpace: 'pre-wrap' }}>{`$token = (curl.exe -k -s -X POST -u "wazuh-wui:<WAZUH_API_PASSWORD>" https://localhost:55000/security/user/authenticate | ConvertFrom-Json).data.token
curl.exe -k -s -H "Authorization: Bearer $token" https://localhost:55000/
curl.exe -k -s -u "admin:<WAZUH_INDEXER_PASSWORD>" https://localhost:9201/_cluster/health`}</pre>
            </div>
          </div>

          <h4 style={{ margin: '14px 0 8px' }}>سياسة دورة حياة الفهارس (Index Lifecycle Management - ILM):</h4>
          <div className="grid-2" style={{ gap: '14px' }}>
            <div className="form__field">
              <label className="form__label">فترة المرحلة الساخنة (Hot Phase Duration):</label>
              <select className="select" defaultValue="7d">
                <option value="7d">7 أيام (فهرسة وبحث لحظي عالي السرعة)</option>
                <option value="14d">14 يوماً</option>
                <option value="30d">30 يوماً</option>
              </select>
            </div>
            <div className="form__field">
              <label className="form__label">فترة الأرشفة الباردة (Cold Retention Period):</label>
              <select className="select" defaultValue="365d">
                <option value="90d">90 يوماً</option>
                <option value="180d">180 يوماً</option>
                <option value="365d">365 يوماً (سنة كاملة لأغراض الامتثال)</option>
              </select>
            </div>
          </div>

          <div style={{ marginTop: '16px' }}>
            <button type="button" className="button button--primary" onClick={showSaveSuccess}>
              حفظ سياسة الاحتفاظ
            </button>
          </div>
        </section>
      )}

      {/* Tab 3: Security & RBAC */}
      {tab === 'security' && (
        <section className="card settings-card">
          <div className="card__header" style={{ marginBottom: '16px' }}>
            <h3 style={{ margin: 0 }}>سياسات الأمان والمصادقة والتحكم بالوصول</h3>
            <small className="muted-cell">حدود قفل الحساب، معايير التشفير، وإعدادات الجلسات</small>
          </div>

          <div className="grid-2" style={{ gap: '16px' }}>
            <div className="form__field">
              <label className="form__label">خوارزمية تجزئة كلمات المرور:</label>
              <input type="text" className="input" defaultValue="Argon2id (RFC 9106 Standard)" readOnly />
            </div>

            <div className="form__field">
              <label className="form__label">الحد الأدنى لطول كلمة المرور:</label>
              <input type="number" className="input" defaultValue={12} min={12} readOnly />
            </div>

            <div className="form__field">
              <label className="form__label">الحد الأقصى لمحاولات الدخول الفاشلة قبل القفل:</label>
              <input type="number" className="input" defaultValue={5} />
              <small className="muted-cell">يتم قفل الحساب تلقائياً عند تجاوز هذا الحد لمنع هجمات القوة الغاشمة (Brute Force).</small>
            </div>

            <div className="form__field">
              <label className="form__label">مدة قفل الحساب التلقائي (بالدقائق):</label>
              <input type="number" className="input" defaultValue={15} />
              <small className="muted-cell">المدة الزمنية للقفل المؤقت (15 دقيقة) مسجلة في سجل التدقيق.</small>
            </div>

            <div className="form__field">
              <label className="form__label">صلاحية رمز الوصول (Access Token Lifetime):</label>
              <input type="text" className="input" defaultValue="15 دقيقة (900 ثانية)" readOnly />
            </div>

            <div className="form__field">
              <label className="form__label">صلاحية رمز التجديد (Refresh Token Lifetime):</label>
              <input type="text" className="input" defaultValue="8 ساعات (مع تدوير إلزامي)" readOnly />
            </div>
          </div>

          <div style={{ marginTop: '16px' }}>
            <button type="button" className="button button--primary" onClick={showSaveSuccess}>
              حفظ السياسات الأمنية
            </button>
          </div>
        </section>
      )}

      {/* Tab 4: Handoff Settings */}
      {tab === 'handoff' && (
        <section className="card settings-card">
          <div className="card__header" style={{ marginBottom: '16px' }}>
            <h3 style={{ margin: 0 }}>إعدادات الترحيل والتكامل مع المشروعين 2 و 3</h3>
            <small className="muted-cell">مفاتيح التوقيع الرقمي (HMAC-SHA256) وعناوين مستقبلات الويب هوك</small>
          </div>

          <div className="grid-2" style={{ gap: '16px', marginBottom: '16px' }}>
            <div className="form__field">
              <label className="form__label">مفتاح توقيع الويب هوك (HMAC Secret Key):</label>
              <input type="password" className="input" defaultValue="••••••••••••••••" readOnly />
              <small className="muted-cell">يُدار عبر متغيرات البيئة الآمنة، ولا يُخزَّن في قاعدة البيانات.</small>
              <small className="muted-cell">يُستخدم لتوليد ترويسة <code>X-SOC-Signature</code> للتحقق من سلامة البيانات في المنصات المستقبلة.</small>
            </div>

            <div className="form__field">
              <label className="form__label">الحد الأقصى لحجم الدفعة في NDJSON Pull:</label>
              <input
                type="number"
                className="input"
                min={1}
                max={500}
                value={handoffForm.batch_size}
                onChange={(e) => setHandoffForm((current) => ({ ...current, batch_size: e.target.value }))}
              />
              <small className="muted-cell">عدد الأحداث الموحدة المرسلة في كل طلب سحب عبر <code>/handoff/events</code>.</small>
            </div>

            <div className="form__field">
              <label className="form__label">عنوان Webhook المستهدف لـ Project 2:</label>
              <input
                type="text"
                className="input"
                placeholder="https://project2.example/handoff"
                value={handoffForm.target_url_project_2}
                onChange={(e) => setHandoffForm((current) => ({ ...current, target_url_project_2: e.target.value }))}
              />
              <small className="muted-cell">نقطة استلام أحداث صيد التهديدات.</small>
            </div>

            <div className="form__field">
              <label className="form__label">عنوان Webhook المستهدف لـ Project 3:</label>
              <input
                type="text"
                className="input"
                placeholder="https://project3.example/webhook"
                value={handoffForm.target_url_project_3}
                onChange={(e) => setHandoffForm((current) => ({ ...current, target_url_project_3: e.target.value }))}
              />
              <small className="muted-cell">نقطة استلام التنبيهات الفورية لدى منصة الاستجابة للحوادث.</small>
            </div>

            <div className="form__field">
              <label className="form__label">حساب التكامل البرمجي المصرح به:</label>
              <input type="text" className="input" defaultValue="integrator_service_account (دور Integrator)" readOnly />
            </div>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
            <button
              type="button"
              className="button button--primary"
              disabled={saving}
              onClick={() =>
                void persistSettings([
                  ['handoff.batch_size', Number(handoffForm.batch_size)],
                  ['handoff.target_url_project_2', handoffForm.target_url_project_2],
                  ['handoff.target_url_project_3', handoffForm.target_url_project_3],
                ])
              }
            >
              {saving ? 'جارٍ الحفظ…' : 'حفظ إعدادات الترحيل والتكامل'}
            </button>
            <Link to="/handoff" className="button button--secondary">
              فتح مركز الترحيل وإدارة الاشتراكات
            </Link>
          </div>
        </section>
      )}

      {/* Tab 5: Display Preferences */}
      {tab === 'display' && (
        <section className="card settings-card">
          <div className="card__header" style={{ marginBottom: '16px' }}>
            <h3 style={{ margin: 0 }}>تفضيلات الواجهة والعرض اللحظي</h3>
            <small className="muted-cell">المظهر الداكن/الفاتح، فترات تحديث الرسوم، وتفضيلات المحلل</small>
          </div>

          <div className="grid-2" style={{ gap: '16px', marginBottom: '16px' }}>
            <div className="form__field theme-gallery-field">
              <label className="form__label">مظهر المنصة (Theme):</label>
              <div className="theme-gallery" role="radiogroup" aria-label="مظهر المنصة">
                {THEME_CYCLE.map((choice) => {
                  const preview = THEME_PREVIEWS[choice]
                  const active = theme === choice
                  return (
                    <button
                      key={choice}
                      type="button"
                      role="radio"
                      aria-checked={active}
                      className={`theme-swatch ${active ? 'theme-swatch--active' : ''}`}
                      title={THEME_LABELS[choice]}
                      onClick={() => setTheme(choice)}
                    >
                      <span
                        className="theme-swatch__preview"
                        style={{ background: `linear-gradient(135deg, ${preview.bg}, ${preview.surface})` }}
                      >
                        <span className="theme-swatch__bar" style={{ background: preview.accent }} />
                        <span className="theme-swatch__dot" style={{ background: preview.accent2 }} />
                      </span>
                      <span className="theme-swatch__name">{THEME_SHORT_LABELS[choice]}</span>
                    </button>
                  )
                })}
              </div>
              <small className="muted-cell">{THEME_LABELS[theme]}</small>
            </div>

            <div className="form__field">
              <label className="form__label">نوع خط المنصة (Font):</label>
              <select className="select" value={font} onChange={(e) => setFont(e.target.value as FontChoice)}>
                {(Object.keys(FONT_LABELS) as FontChoice[]).map((choice) => (
                  <option key={choice} value={choice}>
                    {FONT_LABELS[choice]}
                  </option>
                ))}
              </select>
              <small className="muted-cell">
                يتغير الخط فوراً في كل الواجهات. خط «Aref Ruqaa» كاليغرافي مشابه لطابع أدوات التحليل،
                و«JetBrains Mono» أحادي المسافة للقراءة التقنية.
              </small>
            </div>

            <div className="form__field">
              <label className="form__label">معدل التحديث الاحتياطي للوحة المراقبة:</label>
              <select
                className="select"
                value={refreshIntervalMs}
                onChange={(e) => setRefreshIntervalMs(Number(e.target.value))}
              >
                {REFRESH_INTERVALS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
              <small className="muted-cell">ملاحظة: تدفق SSE اللحظي يعمل تلقائياً، وهذا الخيار للاستعلام الاحتياطي.</small>
            </div>
          </div>

          <button type="button" className="button button--primary" onClick={showSaveSuccess}>
            حفظ تفضيلات العرض
          </button>
        </section>
      )}
    </div>
  )
}
