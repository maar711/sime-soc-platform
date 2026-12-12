import { useEffect, useState, type ReactNode } from 'react'
import { NavLink, useNavigate } from 'react-router-dom'

import { useAuth } from './AuthProvider'
import {
  FONT_LABELS,
  LIGHT_THEMES,
  THEME_LABELS,
  THEME_SHORT_LABELS,
  useUserPreferences,
} from './UserPreferences'

/**
 * الإطار العام للواجهة — شريط جانبي ثابت + ترويسة علوية + محتوى.
 *
 * التصميم يتبع نظام «SOC Central Monitor»: بحريّ داكن، مميّز سايان متوهّج،
 * وبادّج على العنصر النشط (انظر styles.css).
 */

interface NavItem {
  to: string
  label: string
  icon: string
  section: string
}

const NAV_ITEMS: NavItem[] = [
  { to: '/dashboard', label: 'النظرة العامة', icon: 'grid', section: 'المراقبة' },
  { to: '/events', label: 'الأحداث', icon: 'search', section: 'المراقبة' },
  { to: '/alerts', label: 'التنبيهات', icon: 'bell', section: 'المراقبة' },
  { to: '/assets', label: 'الأصول', icon: 'shield', section: 'المراقبة' },
  { to: '/sources', label: 'مصادر السجلات', icon: 'radio', section: 'المراقبة' },
  { to: '/discovery', label: 'ماسح الشبكة', icon: 'search', section: 'المراقبة' },
  { to: '/quality', label: 'جودة البيانات', icon: 'pulse', section: 'المراقبة' },
  { to: '/reports', label: 'التقارير', icon: 'file', section: 'التقارير والتسليم' },
  { to: '/data-products', label: 'منتج البيانات', icon: 'pulse', section: 'التقارير والتسليم' },
  { to: '/handoff', label: 'ترحيل وتسليم البيانات', icon: 'share', section: 'التقارير والتسليم' },
  { to: '/settings', label: 'الإعدادات', icon: 'settings', section: 'الإدارة' },
  { to: '/system/health', label: 'سلامة النظام', icon: 'pulse', section: 'الإدارة' },
  { to: '/admin/users', label: 'المستخدمون والصلاحيات', icon: 'shield', section: 'الإدارة' },
  { to: '/admin/permissions', label: 'مصفوفة الصلاحيات', icon: 'shield', section: 'الإدارة' },
]

const NAV_SECTIONS = ['المراقبة', 'التقارير والتسليم', 'الإدارة']

/** أيقونات Feather/Lucide نمطية — خطوط رفيعة بدون تعبئة. */
const ICON_PATHS: Record<string, string> = {
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z',
  search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.35-4.35',
  bell: 'M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 0 1-3.46 0',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
  radio: 'M12 2a10 10 0 1 0 10 10M5.2 5.2a13 13 0 0 0 0 18M4 12h2M20 12h2M12 8v8M8 12h2M14 12h2',
  file: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6',
  settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z',
  pulse: 'M22 12h-4l-3 9L9 3l-3 9H2',
  share: 'M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8M16 6l-4-4-4 4M12 2v13',
}

function ShieldLogo() {
  return (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <circle cx="12" cy="10" r="3" />
      <path d="M9 17.5A5 5 0 0 1 12 16a5 5 0 0 1 3 1.5" />
    </svg>
  )
}

function useUtcClock() {
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 1000)
    return () => clearInterval(id)
  }, [])
  return now
}

export function AppLayout({ children }: { children: ReactNode }) {
  const now = useUtcClock()
  const { theme, font, toggleTheme, cycleFont } = useUserPreferences()
  const { session, logout } = useAuth()
  const navigate = useNavigate()
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [collapsedSections, setCollapsedSections] = useState<Record<string, boolean>>(() => {
    try {
      return JSON.parse(localStorage.getItem('sime.nav.collapsed') ?? '{}') as Record<string, boolean>
    } catch {
      return {}
    }
  })

  useEffect(() => {
    localStorage.setItem('sime.nav.collapsed', JSON.stringify(collapsedSections))
  }, [collapsedSections])

  const toggleSection = (section: string) => {
    setCollapsedSections((current) => ({ ...current, [section]: !current[section] }))
  }

  const visibleItems = NAV_ITEMS.filter((item) => (
    (item.to !== '/admin/users' && item.to !== '/admin/permissions') ||
    (
      item.to === '/admin/users'
        ? session?.user.permissions.some((permission) => permission === 'users:admin')
        : session?.user.permissions.includes('system:admin')
    )
  ))

  const handleLogout = async () => {
    try {
      await logout()
    } catch {
      navigate('/login', {
        replace: true,
        state: { error: 'تعذّر إبطال الجلسة على الخادم. سجّلت خروجك من هذه الواجهة.' },
      })
    }
  }

  return (
    <div className="app-shell">
      {mobileNavOpen && (
        <button
          type="button"
          className="sidebar-overlay"
          aria-label="إغلاق القائمة"
          onClick={() => setMobileNavOpen(false)}
        />
      )}
      <aside className={`sidebar ${mobileNavOpen ? 'sidebar--open' : ''}`}>
        <div className="brand">
          <span className="brand__logo" aria-hidden="true">
            <ShieldLogo />
          </span>
          <div>
            <div className="brand__name">SOC Central Monitor</div>
            <div className="brand__sub">منصة المراقبة الأمنية</div>
          </div>
        </div>

        <nav className="sidebar-nav" aria-label="التنقّل الرئيسي">
          {NAV_SECTIONS.map((section) => {
            const sectionItems = visibleItems.filter((item) => item.section === section)
            if (sectionItems.length === 0) return null
            const collapsed = Boolean(collapsedSections[section])
            return (
              <div key={section} className={`nav-group ${collapsed ? 'nav-group--collapsed' : ''}`}>
                <button
                  type="button"
                  className="nav-section nav-section--toggle"
                  aria-expanded={!collapsed}
                  onClick={() => toggleSection(section)}
                >
                  <span>{section}</span>
                  <svg
                    width="12"
                    height="12"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2.5"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    className="nav-section__chevron"
                    aria-hidden="true"
                  >
                    <path d={collapsed ? 'M9 18l6-6-6-6' : 'M6 9l6 6 6-6'} />
                  </svg>
                </button>
                <div className="nav-group__items" hidden={collapsed}>
                  {sectionItems.map((item) => (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      onClick={() => setMobileNavOpen(false)}
                      className={({ isActive }) =>
                        isActive ? 'app-nav__link app-nav__link--active' : 'app-nav__link'
                      }
                    >
                      <span className="nav-link-icon">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                          <path d={ICON_PATHS[item.icon]} />
                        </svg>
                      </span>
                      <span>{item.label}</span>
                    </NavLink>
                  ))}
                </div>
              </div>
            )
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="utc-clock">
            <div className="utc-clock__time">
              {now.toISOString().slice(11, 19)} UTC
            </div>
            <div>{now.toLocaleDateString('ar-EG', { day: 'numeric', month: 'long', year: 'numeric' })}</div>
          </div>
          <button
            type="button"
            className="theme-toggle"
            onClick={cycleFont}
            title={FONT_LABELS[font]}
            aria-label={FONT_LABELS[font]}
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M4 20l7-16h2l7 16" />
              <path d="M7 14h10" />
            </svg>
            <span className="theme-toggle__label">الخط</span>
          </button>
          <button
            type="button"
            className="theme-toggle"
            onClick={toggleTheme}
            title={THEME_LABELS[theme]}
            aria-label={THEME_LABELS[theme]}
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              {theme === 'fusion' ? (
                <>
                  <circle cx="9" cy="12" r="6" />
                  <circle cx="15" cy="12" r="6" />
                  <path d="M12 6v12" />
                </>
              ) : LIGHT_THEMES.includes(theme) ? (
                <>
                  <circle cx="12" cy="12" r="5" />
                  <path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42" />
                </>
              ) : (
                <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />
              )}
            </svg>
            <span className="theme-toggle__label">
              {THEME_SHORT_LABELS[theme]}
            </span>
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar__title">
            <button
              type="button"
              className="mobile-nav-toggle"
              aria-label="فتح القائمة"
              onClick={() => setMobileNavOpen((current) => !current)}
            >
              ☰
            </button>
            <i className="topbar__status-dot" />
            <span className="topbar__brand-text">SOC Central Monitor</span>
          </div>
          <div className="topbar__controls">
            <span className="topbar__username">{session?.user.username}</span>
            <button type="button" className="button button--secondary" onClick={handleLogout}>
              تسجيل الخروج
            </button>
          </div>
        </header>

        <main className="app-main">{children}</main>
      </div>
    </div>
  )
}
