import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// ═══════════════════════════════════════════════════════════════════
// إعداد Vite
// ═══════════════════════════════════════════════════════════════════
export default defineConfig({
  plugins: [react()],

  server: {
    port: 5173,
    host: true, // يسمح بالوصول من خارج الحاوية
    strictPort: true,

    // وكيل التطوير: يوجّه /api إلى خدمة الـ API.
    // ملاحظة: هذا مسار بديل عن VITE_API_BASE_URL المطلق.
    // المعتاد في المشروع هو العنوان المطلق + CORS (لأنه يطابق الإنتاج)،
    // والوكيل مُبقى لمن يعمل خلف شبكة تمنع المنافذ المباشرة.
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },

  build: {
    outDir: 'dist',
    // مسار منفصل عن مسار SPA /assets حتى لا يتعارض مخزون الأصول مع صفحة الأصول.
    assetsDir: 'static',
    sourcemap: true, // خرائط المصدر مفيدة لتشخيص أخطاء العرض في بيئة SOC
  },
})
