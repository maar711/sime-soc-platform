# ═══════════════════════════════════════════════════════════════════
# SOC Platform — صورة الواجهة البرمجية
# سياق البناء (build context) = جذر المستودع، لا مجلد backend/
# والسبب: نحتاج نسخ المجلدات التصريحية (normalization/, authentication/,
#         assets/, database/) إلى داخل الصورة — وهي خارج backend/.
# أمر البناء الصحيح:
#   docker build -f backend/Dockerfile -t soc-platform-api:dev .
# ═══════════════════════════════════════════════════════════════════
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app/backend

# curl مطلوب لفحص السلامة (HEALTHCHECK) داخل الحاوية
# iputils-ping مطلوب لماسح الشبكة (ICMP) — TCP وحده لا يرى الأجهزة الصامتة
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl iputils-ping fonts-dejavu-core fonts-noto-core fonts-hosny-amiri \
    && rm -rf /var/lib/apt/lists/*

# طبقة الاعتماديات أولاً — تُخزَّن مؤقتاً ولا تُعاد إلا عند تغيّر pyproject.toml
COPY backend/pyproject.toml backend/README.md ./
RUN pip install --upgrade pip --timeout 120 --retries 10 \
    && python -c "import pathlib, tomllib; data = tomllib.loads(pathlib.Path('pyproject.toml').read_text(encoding='utf-8')); pathlib.Path('/tmp/requirements.txt').write_text('\n'.join(data['project']['dependencies']), encoding='utf-8')" \
    && pip install --timeout 120 --retries 10 -r /tmp/requirements.txt \
    && pip install --timeout 120 --retries 10 hatchling

# كود التطبيق في طبقة منفصلة: تعديله لا يعيد تنزيل الاعتماديات
COPY backend/app ./app
RUN pip install --no-deps --no-build-isolation --timeout 120 --retries 10 .

# ─── المجلدات التصريحية — يقرأها التطبيق وقت التشغيل ────────────────
# normalization/  : مواصفات تعيين ECS لكل نوع مصدر (المرحلة 3)
# authentication/ : سياسات RBAC وأدوار النظام (المرحلة 8)
# assets/         : تصنيف الأصول وقوالب الاستيراد (المرحلة 7)
# schemas/        : JSON Schema — عقد الحدث الموحّد والتسليم (المرحلة 3)
# database/       : تهجيرات Alembic — يعمل منها الأمر داخل الحاوية
#
# ملاحظة: ops/ غير منسوخ عن قصد — قوالب فهارس Elasticsearch تُطبَّق من
# سكربت نشر، لا يقرأها التطبيق وقت التشغيل.
COPY normalization /app/normalization
COPY authentication /app/authentication
COPY assets /app/assets
COPY schemas /app/schemas
COPY database /app/database
COPY scripts /app/scripts

ENV PYTHONPATH=/app

EXPOSE 8000

# فحص السلامة يستخدم نقطة النبض (liveness) لا الجاهزية (readiness):
# الحاوية "حيّة" حتى لو تعطّل Elasticsearch — الجاهزية تُفحص على مستوى المُنسّق.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://localhost:8000/api/v1/system/health/live || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
