-- ============================================================================
-- SOC Platform - تحصين أدوار PostgreSQL (الخطوة 3)
-- ============================================================================
-- يُنفَّذ بمستخدم إداري (postgres) مرة واحدة لكل بيئة، بعد التهجيرات:
--   psql -U postgres -d soc_platform -f deployment/scripts/db-hardening.sql
--
-- ⚠️ غيّر كلمتي السر قبل التنفيذ. ولا تستخدم حساب المالك (owner) لتشغيل
--    التطبيق: المالك يستطيع DDL وحذف الجداول، والتطبيق لا يحتاج ذلك أبداً.
-- ============================================================================

\set ON_ERROR_STOP on

-- 1) دور التطبيق: قراءة وكتابة فقط، بلا DDL
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soc_app') THEN
        CREATE ROLE soc_app LOGIN PASSWORD 'CHANGE_ME_APP_PASSWORD';
    END IF;
END
$$;

-- 2) دور القراءة فقط: للتقارير ولوحات المراقبة الخارجية
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soc_readonly') THEN
        CREATE ROLE soc_readonly LOGIN PASSWORD 'CHANGE_ME_READONLY_PASSWORD';
    END IF;
END
$$;

-- 3) لا إنشاء كائنات في public من أي دور عام
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO soc_app, soc_readonly;

-- 4) التطبيق: DML فقط على الجداول الحالية
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO soc_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO soc_app;

-- 5) القراءة فقط
GRANT SELECT ON ALL TABLES IN SCHEMA public TO soc_readonly;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO soc_readonly;

-- 6) الجداول المستقبلية (تُنشأ بالتهجيرات) ترث نفس الصلاحيات
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO soc_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO soc_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT ON TABLES TO soc_readonly;

-- 7) حدود تمنع استنزاف الاتصالات والاستعلامات المعلّقة
ALTER ROLE soc_app SET statement_timeout = '30s';
ALTER ROLE soc_app SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE soc_app SET lock_timeout = '10s';
ALTER ROLE soc_readonly SET statement_timeout = '60s';

-- 8) منع الاتصال العام (اختياري لكنه موصى به في الإنتاج).
--    تأكد أن أدوارك الفعلية مذكورة قبل التنفيذ وإلا فقدت الوصول.
-- REVOKE CONNECT ON DATABASE soc_platform FROM PUBLIC;
-- GRANT CONNECT ON DATABASE soc_platform TO soc_app, soc_readonly, postgres;

-- 9) تحقق سريع
SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole
FROM pg_roles
WHERE rolname IN ('soc_app', 'soc_readonly');
