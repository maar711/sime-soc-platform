/**
 * إعدادات الواجهة — مصدر الحقيقة الوحيد لقيم التهيئة.
 *
 * لا يُقرأ `import.meta.env` مباشرة خارج هذا الملف. نفس القاعدة المطبَّقة
 * على الخادم (`core/config.py`): إعداد قابل للتدقيق من نقطة واحدة.
 */

function required(name: string, value: string | undefined): string {
  if (!value) {
    throw new Error(
      `متغيّر البيئة ${name} غير مُعرَّف. انسخ frontend/.env.example إلى .env.local ثم أعد التشغيل.`
    )
  }
  return value
}

export const config = {
  apiBaseUrl: required('VITE_API_BASE_URL', import.meta.env.VITE_API_BASE_URL),

  /** مدة إعادة الاستعلام التلقائي — اللوحة لحظية، فالتحديث الدوري جزء من التصميم */
  pollIntervalMs: Number(import.meta.env.VITE_POLL_INTERVAL_MS ?? 5000),

  /** ترويسة معرّف الطلب — تُربط بسجلات الخادم لتتبّع أي طلب */
  requestIdHeader: 'X-Request-ID',
} as const
