# ═══════════════════════════════════════════════════════════════════
# SOC Platform — أوامر التشغيل المعتادة
# ═══════════════════════════════════════════════════════════════════
# اختياري: كل أمر هنا مكتوب يدوياً أيضاً في docker/README.md.
# على Windows قد لا يكون make مثبَّتاً — استخدم أوامر docker compose مباشرة.
# ═══════════════════════════════════════════════════════════════════

# --env-file إلزامي: ملف .env في جذر المستودع لا بجانب ملف التنسيق
COMPOSE := docker compose --env-file .env --file docker/docker-compose.yml
CORE    := --profile core --profile app
FULL    := --profile core --profile app --profile security --profile collectors

.PHONY: help init up full down reset ps logs health verify ingest-seven \
        security-scan security-verify test test-unit lint format migrate migration \
        revision db-shell api-shell shellcheck

help:  ## عرض هذه القائمة
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

# ─── التهيئة ────────────────────────────────────────────────────────
init:  ## تهيئة أولى — إنشاء .env من القالب
	@test -f .env || (cp .env.example .env && echo "أُنشئ .env — عدّل SOC_SECRET_KEY و POSTGRES_PASSWORD قبل أي استخدام حقيقي")
	@echo "جاهز. التالي: make up"

# ─── التشغيل ────────────────────────────────────────────────────────
up:  ## تشغيل الأساس + التطبيق
	$(COMPOSE) $(CORE) up -d

full:  ## تشغيل كل الطبقات (بلا Kibana)
	$(COMPOSE) $(FULL) up -d

down:  ## إطفاء الخدمات (البيانات تبقى)
	$(COMPOSE) $(FULL) down

reset:  ## ⚠️ إطفاء ومسح كل البيانات — بيئة نظيفة للعرض التجريبي
	$(COMPOSE) $(FULL) down -v
	@echo "مُسحت كل البيانات. شغّل: make up"

ps:  ## حالة الخدمات
	$(COMPOSE) $(FULL) ps

logs:  ## متابعة السجلات — مثال: make logs S=api
	$(COMPOSE) logs -f $(S)

health:  ## تقرير سلامة النظام من الـ API
	@curl -s http://localhost:8000/api/v1/system/health | python -m json.tool 2>/dev/null \
		|| echo "الـ API لا يستجيب على المنفذ 8000"

verify:  ## فحص البنية التحتية كاملاً — تقرير Markdown ورمز خروج ذو معنى
	@bash deployment/scripts/verify-infra.sh

ingest-seven:  ## جمع أحدث السجلات من المصادر السبعة وتشغيل الخط
	backend/.venv/Scripts/python.exe scripts/collect_seven_sources.py --from-fixtures

security-scan:  ## فحص الأسرار والملفات الحساسة والاعتماديات
	powershell -ExecutionPolicy Bypass -File scripts/security_scan.ps1

security-verify:  ## اختبار حماية حي وإصدار تقرير
	backend/.venv/Scripts/python.exe scripts/verify_security.py

# ─── قاعدة البيانات ─────────────────────────────────────────────────
migrate:  ## تطبيق كل التهجيرات
	cd database && alembic upgrade head

migration:  ## توليد تهجير — مثال: make migration M="add assets"
	cd database && alembic revision --autogenerate -m "$(M)"

revision:  ## تهجير فارغ للتعديل اليدوي — مثال: make revision M="seed roles"
	cd database && alembic revision -m "$(M)"

db-shell:  ## جلسة psql داخل الحاوية
	$(COMPOSE) exec postgres psql -U soc_app -d soc_platform

api-shell:  ## جلسة داخل حاوية الـ API
	$(COMPOSE) exec api bash

# ─── التطوير ────────────────────────────────────────────────────────
test:  ## كل الاختبارات
	cd backend && pytest

test-unit:  ## اختبارات الوحدة فقط — بلا خدمات خارجية
	cd backend && pytest -m unit

lint:  ## فحص الكود
	cd backend && ruff check . && mypy app
	cd frontend && npm run typecheck

format:  ## تنسيق الكود
	cd backend && ruff format . && ruff check --fix .

shellcheck:  ## فحص سكربتات النشر
	shellcheck deployment/scripts/*.sh
