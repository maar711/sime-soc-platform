/// <reference types="vite/client" />

// أنواع متغيّرات البيئة المتاحة عبر import.meta.env
interface ImportMetaEnv {
  readonly VITE_API_BASE_URL: string
  readonly VITE_POLL_INTERVAL_MS?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
