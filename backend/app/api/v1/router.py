"""مُجمِّع مسارات الإصدار الأول من الـ API.

كل وحدة مجال تُسجّل مسارها هنا. هذا الملف هو **خريطة الـ API الكاملة** —
نظرة واحدة تكفي لمعرفة ما هو مُنفَّذ فعلاً.

المسارات المخطَّطة (تُضاف مع تقدّم المراحل):
    assets         → /assets                      (المرحلة 7)
    events         → /events                      (المرحلة 5)
    alerts         → /alerts                      (المرحلة 6)
    quality        → /quality                     (المرحلة 4)
    sources_health → /sources/health              (المرحلة 10)
    handoff        → /handoff                     (المرحلة 11)
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import system
from app.modules.alerts.router import router as alerts_router
from app.modules.assets.router import router as assets_router
from app.modules.audit.router import router as audit_router
from app.modules.authentication.router import router as authentication_router
from app.modules.dashboard.router import router as dashboard_router
from app.modules.data_products.router import router as data_products_router
from app.modules.discovery.router import router as discovery_router
from app.modules.events.router import router as events_router
from app.modules.handoff.router import router as handoff_router
from app.modules.ingestion.agent_router import router as agent_ingest_router
from app.modules.ingestion.router import router as ingestion_router
from app.modules.quality.router import router as quality_router
from app.modules.reports.router import router as reports_router
from app.modules.roles.router import router as roles_router
from app.modules.sources.router import router as sources_router
from app.modules.users.router import router as users_router

api_router = APIRouter()

# ─── النظام — مُنفَّذ ────────────────────────────────────────────────
api_router.include_router(system.router)

# ─── المصادقة وإدارة الهوية — مُنفَّذ (المرحلة 5 / Prompt 06) ─────────
# بلا `prefix` هنا: كل وحدة تحمل `prefix` و`tags` بنفسها. وتكرارهما في
# الموضعين كان يُنتج `/auth/auth/...` بلا خطأ ظاهر — الراوتر يقبل البادئتين
# ويدمجهما، ويظهر العطل في التوثيق المولَّد لا في الاستثناء.
api_router.include_router(authentication_router)
api_router.include_router(users_router)
api_router.include_router(roles_router)
api_router.include_router(audit_router)

# ─── الأصول — Phase 7 ───────────────────────────────────────────────
api_router.include_router(assets_router)

# ─── مصادر السجلات — UC-03 ──────────────────────────────────────────
api_router.include_router(sources_router)

# ─── اكتشاف الشبكة النشط — فحص LAN والمنافذ المفتوحة ─────────────────
api_router.include_router(discovery_router)

# ─── لوحة المراقبة — Phase 15 ───────────────────────────────────────
api_router.include_router(dashboard_router)

# ─── الأحداث — Phase 16 / UC-05 ─────────────────────────────────────
api_router.include_router(events_router)

# ─── التنبيهات — Phase 6 ──────────────────────────────────────────
api_router.include_router(alerts_router)

# ─── الجودة — Phase 4 ──────────────────────────────────────────────
api_router.include_router(quality_router)

# ─── منتج بيانات المشروع 1 — العقود، SLO، صحة التسليم (Phase 13) ──────
api_router.include_router(data_products_router)

# ─── التسليم — Phase 11 ────────────────────────────────────────────
api_router.include_router(handoff_router)

# ─── التقارير والتصدير المفهرس — PDF / PowerPoint / JSON / CSV / Backup ──
api_router.include_router(reports_router)

# ─── الجمع والتوحيد — خط الأنابيب (المرحلتان 1 و3) ─────────────────
api_router.include_router(ingestion_router)

# ─── استقبال وكلاء SIME المُنصَّبين على أجهزة الشبكة ──────────────────────
# مسار منفصل لأن الوكيل يستخدم رمزاً مشتركاً لا حساب مستخدم/RBAC.
api_router.include_router(agent_ingest_router)
