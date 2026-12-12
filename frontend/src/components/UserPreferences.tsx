import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'

export type Theme =
  | 'dark'
  | 'light'
  | 'fusion'
  | 'wazuh'
  | 'wazuh-light'
  | 'splunk'
  | 'matrix'
  | 'sentinel'

export type FontChoice = 'default' | 'cairo' | 'plex' | 'naskh' | 'script' | 'mono'

export const THEME_CYCLE: Theme[] = [
  'dark',
  'light',
  'fusion',
  'wazuh',
  'wazuh-light',
  'splunk',
  'matrix',
  'sentinel',
]

export const LIGHT_THEMES: Theme[] = ['light', 'wazuh-light']

export const FONT_CYCLE: FontChoice[] = ['default', 'cairo', 'plex', 'naskh', 'script', 'mono']

export const THEME_LABELS: Record<Theme, string> = {
  dark: 'الوضع الليلي — Cyber Dark Command Center (الافتراضي)',
  light: 'الوضع النهاري — Light',
  fusion: 'وضع الاندماج — Fusion (سايان + ماجنتا)',
  wazuh: 'Wazuh Command — كحلي وتركوازي (مستوحى من Wazuh)',
  'wazuh-light': 'Wazuh Daylight — نهاري تركوازي نظيف',
  splunk: 'Splunk Forge — فحمي وماجنتا (مستوحى من Splunk)',
  matrix: 'Matrix Ops — طرفية خضراء عالية التباين',
  sentinel: 'Sentinel Steel — فولاذي وكهرماني (مستوحى من MSSP)',
}

export const THEME_SHORT_LABELS: Record<Theme, string> = {
  dark: 'ليلي',
  light: 'نهاري',
  fusion: 'Fusion',
  wazuh: 'Wazuh',
  'wazuh-light': 'Daylight',
  splunk: 'Splunk',
  matrix: 'Matrix',
  sentinel: 'Sentinel',
}

export interface ThemePreview {
  bg: string
  surface: string
  accent: string
  accent2: string
}

export const THEME_PREVIEWS: Record<Theme, ThemePreview> = {
  dark: { bg: '#0b131e', surface: '#131e2e', accent: '#00e5ff', accent2: '#7c5cff' },
  light: { bg: '#eef2f7', surface: '#ffffff', accent: '#0098c4', accent2: '#7c3aed' },
  fusion: { bg: '#080711', surface: '#121026', accent: '#00e5ff', accent2: '#ff2bd6' },
  wazuh: { bg: '#0c1a24', surface: '#122836', accent: '#00c9a7', accent2: '#3b9dff' },
  'wazuh-light': { bg: '#eef4f7', surface: '#ffffff', accent: '#0b7d72', accent2: '#2563eb' },
  splunk: { bg: '#0f0f15', surface: '#17171f', accent: '#ff2c8a', accent2: '#ff8a3c' },
  matrix: { bg: '#020805', surface: '#06130c', accent: '#21ff7a', accent2: '#00d9ff' },
  sentinel: { bg: '#0b1420', surface: '#101d2b', accent: '#4da3ff', accent2: '#ffb020' },
}

export const FONT_LABELS: Record<FontChoice, string> = {
  default: 'الخط الافتراضي — Segoe UI',
  cairo: 'Cairo — عربي حديث واضح',
  plex: 'IBM Plex Sans Arabic — احترافي',
  naskh: 'Noto Naskh Arabic — نسخ تقليدي',
  script: 'Aref Ruqaa — خط عربي كاليغرافي (شبيه بأدوات التحليل)',
  mono: 'JetBrains Mono — خط برمجي/أحادي المسافة',
}

export const REFRESH_INTERVALS = [
  { value: 5000, label: '5 ثوانٍ' },
  { value: 15000, label: '15 ثانية' },
  { value: 30000, label: '30 ثانية' },
] as const

interface UserPreferences {
  theme: Theme
  font: FontChoice
  refreshIntervalMs: number
  setTheme: (theme: Theme) => void
  setFont: (font: FontChoice) => void
  setRefreshIntervalMs: (interval: number) => void
  toggleTheme: () => void
  cycleFont: () => void
}

const PreferencesContext = createContext<UserPreferences | null>(null)

function readTheme(): Theme {
  try {
    const stored = localStorage.getItem('soc-theme')
    return THEME_CYCLE.includes(stored as Theme) ? (stored as Theme) : 'dark'
  } catch {
    return 'dark'
  }
}

function readFont(): FontChoice {
  try {
    const stored = localStorage.getItem('soc-font')
    return FONT_CYCLE.includes(stored as FontChoice) ? (stored as FontChoice) : 'default'
  } catch {
    return 'default'
  }
}

function readRefreshInterval(): number {
  try {
    const stored = Number(localStorage.getItem('soc-refresh-interval-ms'))
    return REFRESH_INTERVALS.some((option) => option.value === stored) ? stored : 5000
  } catch {
    return 5000
  }
}

export function UserPreferencesProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(readTheme)
  const [font, setFont] = useState<FontChoice>(readFont)
  const [refreshIntervalMs, setRefreshIntervalMs] = useState(readRefreshInterval)

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    try {
      localStorage.setItem('soc-theme', theme)
    } catch {
      // Preferences remain active for this page session when storage is unavailable.
    }
  }, [theme])

  useEffect(() => {
    document.documentElement.setAttribute('data-font', font)
    try {
      localStorage.setItem('soc-font', font)
    } catch {
      // Preferences remain active for this page session when storage is unavailable.
    }
  }, [font])

  useEffect(() => {
    try {
      localStorage.setItem('soc-refresh-interval-ms', String(refreshIntervalMs))
    } catch {
      // Preferences remain active for this page session when storage is unavailable.
    }
  }, [refreshIntervalMs])

  const value = useMemo<UserPreferences>(
    () => ({
      theme,
      font,
      refreshIntervalMs,
      setTheme,
      setFont,
      setRefreshIntervalMs,
      toggleTheme: () =>
        setTheme((current) => THEME_CYCLE[(THEME_CYCLE.indexOf(current) + 1) % THEME_CYCLE.length]),
      cycleFont: () =>
        setFont((current) => FONT_CYCLE[(FONT_CYCLE.indexOf(current) + 1) % FONT_CYCLE.length]),
    }),
    [theme, font, refreshIntervalMs]
  )

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>
}

export function useUserPreferences(): UserPreferences {
  const preferences = useContext(PreferencesContext)
  if (!preferences) {
    throw new Error('useUserPreferences must be used within UserPreferencesProvider')
  }
  return preferences
}
