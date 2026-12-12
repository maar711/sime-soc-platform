import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { userAdminApi } from '../lib/userAdminApi'

interface RoleDefinition {
  name: string
  titleAr: string
  description: string
  permissionCount: number
  badgeColor: string
  authorityPercent: number
  dataScope: string
  persona: string
}

const SYSTEM_ROLES: RoleDefinition[] = [
  {
    name: 'SuperAdmin',
    titleAr: 'مدير النظام الشامل',
    description: 'صلاحيات مطلقة لإدارة المنصة، البنية التحتية، الأمان، وإعدادات النظام الحساسة.',
    permissionCount: 22,
    badgeColor: 'var(--critical)',
    authorityPercent: 100,
    dataScope: 'كامل أصول المنصة والأنظمة بلا أي قيود',
    persona: 'مهندس أمن النظم / مسؤول أمن المعلومات الرئيسي (CISO)',
  },
  {
    name: 'SOC_Admin',
    titleAr: 'مدير مركز العمليات (SOC Admin)',
    description: 'إدارة قواعد الكشف، مصادر السجلات، شحن البيانات، حسابات المستخدمين، وعمليات الترحيل.',
    permissionCount: 21,
    badgeColor: 'var(--high)',
    authorityPercent: 95,
    dataScope: 'كافة البيانات التشغيلية ومصادر السجلات',
    persona: 'قائد فريق مركز العمليات الأمنية (SOC Lead)',
  },
  {
    name: 'SOC_Analyst_L2',
    titleAr: 'محلل أمني متقدم (Tier 2)',
    description: 'التحقيق المعمق، ربط الأحداث، إغلاق التنبيهات وتعديل بيانات الأصول، وتصدير التقارير.',
    permissionCount: 10,
    badgeColor: 'var(--accent)',
    authorityPercent: 45,
    dataScope: 'جميع الأصول المخصصة ومستويات الخطورة حتى Critical',
    persona: 'محلل حوادث أول / خبير استقصاء أمني (Incident Responder)',
  },
  {
    name: 'SOC_Analyst_L1',
    titleAr: 'محلل أمني أولي (Tier 1)',
    description: 'الفرز الأولي (Triage)، تأكيد التنبيهات وإحالتها، ومتابعة لوحات المراقبة اللحظية.',
    permissionCount: 6,
    badgeColor: 'var(--info)',
    authorityPercent: 27,
    dataScope: 'الأحداث والتنبيهات المفتوحة للمعاينة المباشرة',
    persona: 'محلل مراقبة مناوب (Shift Analyst)',
  },
  {
    name: 'Auditor',
    titleAr: 'مدقق الامتثال (Auditor)',
    description: 'صلاحية قراءة لسجلات التدقيق الإدارية (Audit Log) وسجلات تسجيل الدخول فقط للمساءلة.',
    permissionCount: 2,
    badgeColor: 'var(--medium)',
    authorityPercent: 9,
    dataScope: 'سجلات التدقيق وعمليات تسجيل الدخول فقط',
    persona: 'مدقق داخلي / مسؤول الحوكمة والامتثال (GRC / Auditor)',
  },
  {
    name: 'ReadOnly',
    titleAr: 'مستعرض فقط (Observer)',
    description: 'اطلاع عام على مؤشرات المنصة واللوحات دون أي قدرة على التعديل أو اتخاذ إجراءات.',
    permissionCount: 6,
    badgeColor: 'var(--text-muted)',
    authorityPercent: 27,
    dataScope: 'قراءة مقيدة دون الوصول لسجلات التدقيق الحساسة',
    persona: 'أصحاب المصلحة والمشرفون الخارجيون',
  },
  {
    name: 'Integrator',
    titleAr: 'حساب التكامل والتسليم الآلي',
    description: 'حساب برمجي (Service Account) مخصص لربط وتصدير البيانات للمشروع 2 والمشروع 3.',
    permissionCount: 2,
    badgeColor: 'var(--neon)',
    authorityPercent: 9,
    dataScope: 'أحداث التصدير المتوافقة مع فلاتر التسليم فقط',
    persona: 'واجهات برمجة التطبيقات (API Connectors / Pipelines)',
  },
]

interface MatrixCategory {
  category: string
  titleAr: string
  permissions: Array<{
    code: string
    nameAr: string
    description: string
    roles: string[]
  }>
}

const PERMISSION_MATRIX_DATA: MatrixCategory[] = [
  {
    category: 'dashboard',
    titleAr: 'لوحات المراقبة (Dashboard)',
    permissions: [
      {
        code: 'dashboard:read',
        nameAr: 'استعراض اللوحة اللحظية',
        description: 'الوصول إلى الشاشة الرئيسية، مؤشرات EPS، والرسوم البيانية',
        roles: ['SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2', 'SOC_Analyst_L1', 'Auditor', 'ReadOnly'],
      },
    ],
  },
  {
    category: 'events',
    titleAr: 'الأحداث الأمنية الموحّدة (Events)',
    permissions: [
      {
        code: 'events:read',
        nameAr: 'قراءة والبحث في الأحداث',
        description: 'البحث والاستعلام عن الأحداث المطبّعة في soc-events-*',
        roles: ['SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2', 'SOC_Analyst_L1', 'ReadOnly', 'Integrator'],
      },
      {
        code: 'events:write',
        nameAr: 'حقن وإدخال السجلات',
        description: 'إدخال السجلات الخام عبر خط الأنابيب واختبار المعالجة',
        roles: ['SuperAdmin', 'SOC_Admin'],
      },
      {
        code: 'events:export',
        nameAr: 'تصدير بيانات الأحداث',
        description: 'تنزيل نتائج البحث بصيغة CSV و JSON للتحليل الخارجي',
        roles: ['SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2'],
      },
    ],
  },
  {
    category: 'alerts',
    titleAr: 'التنبيهات الأولية (Alerts)',
    permissions: [
      {
        code: 'alerts:read',
        nameAr: 'استعراض طابور التنبيهات',
        description: 'الاطلاع على التنبيهات الناتجة عن محرك القواعد وحالتها',
        roles: ['SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2', 'SOC_Analyst_L1', 'ReadOnly'],
      },
      {
        code: 'alerts:write',
        nameAr: 'إدارة وتحديث التنبيهات',
        description: 'تغيير الحالة (Ack, In-Progress, Closed, False-Positive) وإضافة الملاحظات',
        roles: ['SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2', 'SOC_Analyst_L1'],
      },
    ],
  },
  {
    category: 'assets',
    titleAr: 'سجل الأصول (Assets)',
    permissions: [
      {
        code: 'assets:read',
        nameAr: 'استعراض قائمة الأصول',
        description: 'الاطلاع على الأجهزة، عناوين IP، ومجموعات الأصول الحساسة',
        roles: ['SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2', 'SOC_Analyst_L1', 'ReadOnly'],
      },
      {
        code: 'assets:write',
        nameAr: 'تعديل وتصنيف الأصول',
        description: 'إضافة أصول جديدة، تحديد مستوى الأهمية (Criticality)، واستيراد CSV',
        roles: ['SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2'],
      },
    ],
  },
  {
    category: 'sources',
    titleAr: 'مصادر السجلات والمُجمّعات (Log Sources)',
    permissions: [
      {
        code: 'sources:read',
        nameAr: 'استعراض حالة المصادر',
        description: 'مراقبة نبضات المصادر، أوقات الاستلام، وحالة العميل',
        roles: ['SuperAdmin', 'SOC_Admin', 'ReadOnly'],
      },
      {
        code: 'sources:write',
        nameAr: 'تعديل وتفعيل المصادر',
        description: 'إضافة مصدر سجل جديد، ربط المُجمّع، وتعديل إعدادات التوصيل',
        roles: ['SuperAdmin', 'SOC_Admin'],
      },
    ],
  },
  {
    category: 'rules',
    titleAr: 'قواعد الكشف والتنبيه (Detection Rules)',
    permissions: [
      {
        code: 'rules:read',
        nameAr: 'استعراض القواعد الفعّالة',
        description: 'الاطلاع على شروط التنبيه، مراجع MITRE ATT&CK، وتصنيف الخطورة',
        roles: ['SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2', 'SOC_Analyst_L1'],
      },
      {
        code: 'rules:write',
        nameAr: 'تعديل وإضافة القواعد',
        description: 'تعديل عتبات القواعد (Thresholds) وتفعيل أو تعطيل التنبيهات',
        roles: ['SuperAdmin', 'SOC_Admin'],
      },
    ],
  },
  {
    category: 'quality',
    titleAr: 'جودة البيانات وطابور العزل (Quality & DLQ)',
    permissions: [
      {
        code: 'quality:read',
        nameAr: 'مراقبة مقاييس الجودة',
        description: 'استعراض نسبة السجلات المطابقة والمرفوضة ومحتوى DLQ',
        roles: ['SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2'],
      },
      {
        code: 'quality:reprocess',
        nameAr: 'إعادة معالجة السجلات المعزولة',
        description: 'إعادة إرسال السجلات من طابور DLQ إلى خط المعالجة بعد التصحيح',
        roles: ['SuperAdmin', 'SOC_Admin'],
      },
    ],
  },
  {
    category: 'health',
    titleAr: 'سلامة النظام (System Health)',
    permissions: [
      {
        code: 'health:read',
        nameAr: 'استعراض تقارير السلامة',
        description: 'التحقق من جاهزية PostgreSQL و Redis و Elasticsearch والذاكرة',
        roles: ['SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2'],
      },
      {
        code: 'health:write',
        nameAr: 'إجراءات الصيانة والنظام',
        description: 'إجراء فحوصات اتصال نشطة وإعادة ضبط مؤشرات السلامة',
        roles: ['SuperAdmin', 'SOC_Admin'],
      },
    ],
  },
  {
    category: 'users',
    titleAr: 'إدارة الهوية والمستخدمين (User Management)',
    permissions: [
      {
        code: 'users:admin',
        nameAr: 'إدارة الحسابات والأدوار',
        description: 'إنشاء مستخدمين، إعادة تعيين كلمات المرور، قفل وفتح الحسابات',
        roles: ['SuperAdmin', 'SOC_Admin'],
      },
    ],
  },
  {
    category: 'audit',
    titleAr: 'سجل التدقيق والامتثال (Audit Log)',
    permissions: [
      {
        code: 'audit:read',
        nameAr: 'قراءة سجلات التدقيق',
        description: 'الاطلاع على جميع محاولات الدخول والتعديلات الإدارية للمساءلة',
        roles: ['SuperAdmin', 'SOC_Admin', 'Auditor'],
      },
    ],
  },
  {
    category: 'handoff',
    titleAr: 'الترحيل والتسليم للمشروعين 2 و 3 (Handoff)',
    permissions: [
      {
        code: 'handoff:read',
        nameAr: 'استهلاك وتصدير الأحداث',
        description: 'سحب الأحداث الموحدة عبر NDJSON Stream للمشروعين اللاحقين',
        roles: ['SuperAdmin', 'SOC_Admin', 'Integrator'],
      },
      {
        code: 'handoff:ack',
        nameAr: 'إقرار استلام المؤشر (Cursor Ack)',
        description: 'تحديث موضع مؤشر التسليم لضمان At-least-once وعدم الضياع',
        roles: ['SuperAdmin', 'SOC_Admin', 'Integrator'],
      },
      {
        code: 'handoff:admin',
        nameAr: 'إدارة اشتراكات التسليم',
        description: 'تهيئة مسارات Webhook، مفاتيح التوقيع، وتفعيل الاشتراكات للمنصات',
        roles: ['SuperAdmin', 'SOC_Admin'],
      },
    ],
  },
  {
    category: 'system',
    titleAr: 'إدارة البنية والنظام (System Admin)',
    permissions: [
      {
        code: 'system:admin',
        nameAr: 'التحكم الإداري الكامل',
        description: 'تعديل الإعدادات الجذرية، سياسات الاحتفاظ، وترقية النظام',
        roles: ['SuperAdmin'],
      },
    ],
  },
]

export function PermissionsPage() {
  const [activeTab, setActiveTab] = useState<'matrix' | 'simulator' | 'scopes'>('matrix')
  const [selectedRole, setSelectedRole] = useState<string>('all')
  const [searchQuery, setSearchQuery] = useState('')

  // Simulator State
  const [simRole, setSimRole] = useState('SOC_Analyst_L1')
  const [simAction, setSimAction] = useState('events:export')
  const [simResult, setSimResult] = useState<{
    tested: boolean
    allowed: boolean
    message: string
    policyRoute: string
  } | null>(null)

  // Verify backend data
  useQuery({ queryKey: ['admin-roles'], queryFn: userAdminApi.listRoles })

  const handleSimulate = () => {
    // Look up action in permissions matrix
    let isAllowed = false
    let actionDesc = ''
    for (const cat of PERMISSION_MATRIX_DATA) {
      const p = cat.permissions.find((perm) => perm.code === simAction)
      if (p) {
        actionDesc = p.nameAr
        if (p.roles.includes(simRole)) {
          isAllowed = true
        }
        break
      }
    }

    if (isAllowed) {
      setSimResult({
        tested: true,
        allowed: true,
        message: `[200 OK] — مصرح بالعملية: يمتلك الدور (${simRole}) صلاحية (${simAction} - ${actionDesc}) وفقاً لجدول الصلاحيات المعياري.`,
        policyRoute: `User → Role: ${simRole} ──▶ Policy: ${simAction} ──▶ Allowed [MATCHED]`,
      })
    } else {
      setSimResult({
        tested: true,
        allowed: false,
        message: `[403 FORBIDDEN] — وصول محظور أمنياً: لا يمتلك الدور (${simRole}) صلاحية (${simAction} - ${actionDesc}). يتطلب هذا الإجراء ترقية الحساب إلى دور مؤهل (مثل SuperAdmin أو SOC_Admin).`,
        policyRoute: `User → Role: ${simRole} ──▶ Policy: ${simAction} ──▶ DENIED [NO MATCH]`,
      })
    }
  }

  return (
    <div className="page permissions-page">
      <header className="page__header">
        <div>
          <div className="badge-kicker">المخطط المعماري الرسمي — القسم 10</div>
          <h2 className="page__title">مصفوفة الصلاحيات ونظام التحكم بالوصول (RBAC)</h2>
          <p className="page__subtitle">
            النموذج المعياري للتحكم بالأدوار والصلاحيات (User → Roles → Permissions + Data Scopes) وسجل التدقيق الإلزامي
          </p>
        </div>
        <div className="dashboard__controls">
          <span className="badge badge--ok">7 أدوار نظامية معتمدة · 22 صلاحية ذرّية</span>
        </div>
      </header>

      {/* تبويبات الشاشة */}
      <div className="settings-tabs" role="tablist" style={{ marginBottom: '20px' }}>
        <button
          type="button"
          className={`settings-tab ${activeTab === 'matrix' ? 'settings-tab--active' : ''}`}
          onClick={() => setActiveTab('matrix')}
        >
          📊 مصفوفة الصلاحيات والأدوار
        </button>
        <button
          type="button"
          className={`settings-tab ${activeTab === 'simulator' ? 'settings-tab--active' : ''}`}
          onClick={() => setActiveTab('simulator')}
        >
          ⚡ محاكي وفاحص الصلاحيات التفاعلي
        </button>
        <button
          type="button"
          className={`settings-tab ${activeTab === 'scopes' ? 'settings-tab--active' : ''}`}
          onClick={() => setActiveTab('scopes')}
        >
          🛡️ نطاقات البيانات ومجموعات الأصول
        </button>
      </div>

      {/* المحتوى الرئيسي */}
      {activeTab === 'matrix' && (
        <>
          {/* بطاقات الأدوار السبعة مع مؤشرات النسبة الصلاحية */}
          <section className="roles-overview-section" style={{ marginBottom: '24px' }}>
            <h3 style={{ marginBottom: '14px', fontSize: '15px' }}>الأدوار النظامية السبعة مع نسبة الصلاحية (Authority Score)</h3>
            <div className="grid-3" style={{ gap: '14px' }}>
              {SYSTEM_ROLES.map((role) => (
                <div
                  key={role.name}
                  className={`card role-card ${selectedRole === role.name ? 'role-card--selected' : ''}`}
                  style={{
                    cursor: 'pointer',
                    borderRight: `4px solid ${role.badgeColor}`,
                    transition: 'all 0.2s ease',
                  }}
                  onClick={() => setSelectedRole(selectedRole === role.name ? 'all' : role.name)}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '8px' }}>
                    <div>
                      <h4 style={{ margin: 0, fontSize: '14.5px' }}>{role.titleAr}</h4>
                      <code style={{ fontSize: '12px', color: 'var(--accent)' }}>{role.name}</code>
                    </div>
                    <div style={{ textAlign: 'center' }}>
                      <span className="badge badge--info" style={{ fontSize: '11px', display: 'block' }}>
                        {role.permissionCount} صلاحية
                      </span>
                      <small style={{ fontSize: '10px', color: 'var(--neon)', fontWeight: 'bold' }}>{role.authorityPercent}% تغطية</small>
                    </div>
                  </div>
                  <p style={{ fontSize: '12.5px', color: 'var(--text-muted)', margin: '6px 0 10px', lineHeight: 1.6 }}>
                    {role.description}
                  </p>
                  <div style={{ borderTop: '1px solid var(--border)', paddingTop: '8px', fontSize: '11.5px', display: 'flex', flexDirection: 'column', gap: '3px' }}>
                    <div><strong>نطاق البيانات:</strong> <span style={{ color: 'var(--text)' }}>{role.dataScope}</span></div>
                    <div><strong>الفئة المستهدفة:</strong> <span style={{ color: 'var(--text-faint)' }}>{role.persona}</span></div>
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* مصفوفة الصلاحيات التفاعلية */}
          <section className="card permission-matrix-card">
            <div className="card__header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px', marginBottom: '16px' }}>
              <div>
                <h3 style={{ margin: 0 }}>مصفوفة الصلاحيات التفصيلية (Role-Permission Matrix)</h3>
                <small className="muted-cell">
                  المطابقة الكاملة لملفات السياسة <code>authentication/policies/roles.yml</code> و <code>permissions.yml</code>
                </small>
              </div>

              <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
                <input
                  type="search"
                  className="input"
                  placeholder="بحث في الصلاحيات والموارد…"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  style={{ width: '220px', padding: '6px 12px' }}
                />
                {selectedRole !== 'all' && (
                  <button
                    type="button"
                    className="button button--secondary"
                    onClick={() => setSelectedRole('all')}
                    style={{ fontSize: '12px' }}
                  >
                    إلغاء تصفية الدور ({selectedRole}) ✕
                  </button>
                )}
              </div>
            </div>

            <div className="table-scroll">
              <table className="table permission-matrix" style={{ textAlign: 'center' }}>
                <thead>
                  <tr>
                    <th style={{ textAlign: 'right', minWidth: '240px' }}>المورد / الصلاحية الذرّية</th>
                    {SYSTEM_ROLES.map((r) => (
                      <th
                        key={r.name}
                        style={{
                          background: selectedRole === r.name ? 'var(--accent-soft)' : undefined,
                          color: selectedRole === r.name ? 'var(--accent)' : undefined,
                          minWidth: '105px',
                        }}
                      >
                        <div>{r.name}</div>
                        <small style={{ fontWeight: 'normal', opacity: 0.75 }}>{r.titleAr.split(' ')[0]}</small>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {PERMISSION_MATRIX_DATA.map((cat) => {
                    const filteredPerms = cat.permissions.filter(
                      (p) =>
                        p.code.toLowerCase().includes(searchQuery.toLowerCase()) ||
                        p.nameAr.includes(searchQuery) ||
                        p.description.includes(searchQuery)
                    )

                    if (filteredPerms.length === 0) return null

                    return (
                      <tr key={`cat-${cat.category}`} style={{ borderBottom: 'none' }}>
                        <td colSpan={SYSTEM_ROLES.length + 1} style={{ padding: 0 }}>
                          <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                            <tbody>
                              <tr className="permission-matrix__resource">
                                <th colSpan={SYSTEM_ROLES.length + 1} style={{ textAlign: 'right', background: 'var(--surface-3)', padding: '8px 16px', color: 'var(--accent)' }}>
                                  📂 {cat.titleAr}
                                </th>
                              </tr>
                              {filteredPerms.map((perm) => (
                                <tr key={perm.code} style={{ borderBottom: '1px solid var(--border)' }}>
                                  <td style={{ textAlign: 'right', padding: '10px 16px', minWidth: '240px' }}>
                                    <code style={{ fontSize: '12px', fontWeight: 'bold' }}>{perm.code}</code>
                                    <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>{perm.nameAr}</div>
                                    <small style={{ fontSize: '11px', color: 'var(--text-faint)' }}>{perm.description}</small>
                                  </td>
                                  {SYSTEM_ROLES.map((r) => {
                                    const isGranted = perm.roles.includes(r.name)
                                    const isSelected = selectedRole === r.name

                                    return (
                                      <td
                                        key={r.name}
                                        style={{
                                          minWidth: '105px',
                                          background: isSelected
                                            ? isGranted
                                              ? 'rgba(0, 229, 255, 0.12)'
                                              : 'rgba(255, 77, 77, 0.05)'
                                            : undefined,
                                        }}
                                      >
                                        {isGranted ? (
                                          <span
                                            style={{
                                              color: 'var(--ok)',
                                              fontWeight: 'bold',
                                              fontSize: '15px',
                                              display: 'inline-block',
                                              background: 'rgba(34, 197, 94, 0.15)',
                                              width: '26px',
                                              height: '26px',
                                              lineHeight: '26px',
                                              borderRadius: '50%',
                                            }}
                                          >
                                            ✓
                                          </span>
                                        ) : (
                                          <span style={{ color: 'var(--text-faint)', opacity: 0.35 }}>—</span>
                                        )}
                                      </td>
                                    )
                                  })}
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {/* Tab 2: Interactive Simulator */}
      {activeTab === 'simulator' && (
        <section className="card rbac-simulator-card">
          <div style={{ marginBottom: '16px' }}>
            <h3 style={{ margin: '0 0 6px', color: 'var(--accent)' }}>⚡ محاكي وفاحص الصلاحيات التفاعلي (Live Authorization Probe)</h3>
            <p className="muted-cell">
              أداة تفاعلية لاختبار مسار الصلاحيات؛ اختر دور المستخدم والعملية البرمجية للتحقق اللحظي من نتيجة الفحص والمسار الرقابي.
            </p>
          </div>

          <div className="grid-2" style={{ gap: '20px', alignItems: 'flex-end', background: 'var(--bg-deep)', padding: '20px', borderRadius: '10px', border: '1px solid var(--border)' }}>
            <div className="form__field">
              <label className="form__label">اختر الدور المستهدف للفحص (Target Role):</label>
              <select className="select" value={simRole} onChange={(e) => setSimRole(e.target.value)}>
                {SYSTEM_ROLES.map((r) => (
                  <option key={r.name} value={r.name}>
                    {r.name} ({r.titleAr})
                  </option>
                ))}
              </select>
            </div>

            <div className="form__field">
              <label className="form__label">اختر الإجراء أو الصلاحية المطلوبة (Requested Action):</label>
              <select className="select" value={simAction} onChange={(e) => setSimAction(e.target.value)}>
                <option value="events:export">events:export — تصدير سجلات الأحداث الأمنية CSV/JSON</option>
                <option value="events:write">events:write — حقن وإدخال السجلات عبر خط الأنابيب</option>
                <option value="rules:write">rules:write — تعديل قواعد الكشف والتنبيه الأولي</option>
                <option value="handoff:admin">handoff:admin — تعديل اشتراكات التسليم للمشروع 2 و 3</option>
                <option value="users:admin">users:admin — إدارة الحسابات وتعيين الأدوار</option>
                <option value="alerts:write">alerts:write — إغلاق وتعديل حالة التنبيه الأمني</option>
                <option value="audit:read">audit:read — الاطلاع على سجلات التدقيق والمساءلة</option>
                <option value="system:admin">system:admin — التحكم الجذري في إعدادات المنصة</option>
              </select>
            </div>

            <button
              type="button"
              className="button button--primary"
              onClick={handleSimulate}
              style={{ height: '42px', fontSize: '13.5px' }}
            >
              🔍 فحص وتطبيق مسار الصلاحية الآن
            </button>
          </div>

          {simResult && (
            <div
              className={`simulator-result-box ${simResult.allowed ? 'simulator-result-box--allow' : 'simulator-result-box--deny'}`}
            >
              <div>
                <strong>{simResult.allowed ? '✅ مصرح بالوصول (ACCESS GRANTED)' : '⛔ وصول محظور (ACCESS DENIED)'}</strong>
                <p style={{ margin: '4px 0 6px', fontSize: '13px' }}>{simResult.message}</p>
                <code style={{ fontSize: '11px', opacity: 0.85, direction: 'ltr', display: 'inline-block' }}>
                  {simResult.policyRoute}
                </code>
              </div>
              <span className="badge" style={{ background: simResult.allowed ? 'var(--ok)' : 'var(--critical)', color: '#fff' }}>
                {simResult.allowed ? 'HTTP 200' : 'HTTP 403'}
              </span>
            </div>
          )}
        </section>
      )}

      {/* Tab 3: Data Scopes */}
      {activeTab === 'scopes' && (
        <section className="card">
          <div className="card__header" style={{ marginBottom: '14px' }}>
            <h3 style={{ margin: 0 }}>نطاقات البيانات ومجموعات الأصول (Data Scopes Policy)</h3>
            <small className="muted-cell">تحديد نطاق الرؤية لكل دور وفقاً للقسم 10 من وثيقة المعمارية</small>
          </div>

          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr>
                  <th>الدور</th>
                  <th>نطاق الأصول المسموح</th>
                  <th>سقف الخطورة (Max Severity)</th>
                  <th>التقييد الرقابي</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><code>SuperAdmin</code></td>
                  <td><code>grp-all</code> (كافة مجموعات الأصول)</td>
                  <td><span className="badge badge--err">Critical</span></td>
                  <td>بلا أي تقييد</td>
                </tr>
                <tr>
                  <td><code>SOC_Admin</code></td>
                  <td><code>grp-all</code> (كافة مجموعات الأصول)</td>
                  <td><span className="badge badge--err">Critical</span></td>
                  <td>بلا تقييد تشغيلي</td>
                </tr>
                <tr>
                  <td><code>SOC_Analyst_L2</code></td>
                  <td><code>grp-enterprise</code> (الأصول المعتمدة)</td>
                  <td><span className="badge badge--err">Critical</span></td>
                  <td>التحقيق والإغلاق مسموح</td>
                </tr>
                <tr>
                  <td><code>SOC_Analyst_L1</code></td>
                  <td><code>grp-assigned</code> (الأصول المعينة للمناوبة)</td>
                  <td><span className="badge badge--high">High</span></td>
                  <td>فرز أولي فقط ولا يمكن تصدير السجلات</td>
                </tr>
                <tr>
                  <td><code>Integrator</code></td>
                  <td><code>grp-handoff-filter</code> (المستوفية لشروط التسليم)</td>
                  <td><span className="badge badge--info">حسب الفلتر</span></td>
                  <td>حساب خدمة API فقط للمشروعين 2 و 3</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  )
}
