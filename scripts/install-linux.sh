#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════
# SIME SOC Platform — تثبيت Linux بخطوة واحدة
# ═══════════════════════════════════════════════════════════════════
# ما يفعله:
#   1. ينشئ .env بمفاتيح عشوائية إن لم يكن موجوداً.
#   2. يبني صورة الـ API ويشغّل PostgreSQL وRedis وElasticsearch.
#   3. ينفّذ تهجيرات Alembic قبل إقلاع الـ API (حتى ينجح البذر).
#   4. يشغّل الواجهة والـ API، ثم ينشئ حساب admin بكلمة سر مولّدة.
#
# المتطلبات: Docker Engine 24+ مع Compose v2، وذاكرة ≥ 6 GB، وcurl، وopenssl.
# الاستخدام:
#   bash scripts/install-linux.sh
# ═══════════════════════════════════════════════════════════════════

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

say() { printf '\n\033[1;36m[SIME]\033[0m %s\n' "$*"; }
fail() { printf '\n\033[1;31m[SIME]\033[0m %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || fail "Docker غير مثبَّت. ثبّت Docker Engine ثم أعد المحاولة."
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 غير متاح. ثبّت إضافة compose-plugin."
command -v curl >/dev/null 2>&1 || fail "curl مطلوب لفحص الجاهزية."
command -v openssl >/dev/null 2>&1 || fail "openssl مطلوب لتوليد المفاتيح."

if [ ! -f .env ]; then
  say "إنشاء .env بمفاتيح عشوائية..."
  cp .env.example .env
  soc_secret="$(openssl rand -hex 32)"
  jwt_secret="$(openssl rand -hex 32)"
  db_password="$(openssl rand -hex 16)"
  sed -i "s|^SOC_SECRET_KEY=.*|SOC_SECRET_KEY=${soc_secret}|" .env
  sed -i "s|^JWT_SECRET_KEY=.*|JWT_SECRET_KEY=${jwt_secret}|" .env
  sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${db_password}|" .env
  sed -i "s|^SOC_CORS_ORIGINS=.*|SOC_CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173,http://localhost|" .env
  chmod 600 .env
  say "تم إنشاء .env — لا تشاركه ولا ترفعه إلى Git."
else
  say "يوجد .env مسبقاً — سيُستخدم كما هو."
fi

COMPOSE=(
  docker compose
  --env-file .env
  -f docker/docker-compose.yml
  -f docker/docker-compose.linux.yml
)

say "تشغيل طبقة التخزين (PostgreSQL + Redis + Elasticsearch)..."
"${COMPOSE[@]}" --profile core up -d postgres redis elasticsearch

say "انتظار جاهزية PostgreSQL..."
for _ in $(seq 1 60); do
  status="$(docker inspect -f '{{.State.Health.Status}}' soc-postgres 2>/dev/null || true)"
  [ "$status" = "healthy" ] && break
  sleep 2
done
[ "$(docker inspect -f '{{.State.Health.Status}}' soc-postgres 2>/dev/null || true)" = "healthy" ] \
  || fail "PostgreSQL لم يصبح جاهزاً. راجع: docker logs soc-postgres"

say "بناء صورة الـ API..."
"${COMPOSE[@]}" --profile app build api

say "تنفيذ تهجيرات قاعدة البيانات..."
"${COMPOSE[@]}" --profile app run --rm --no-deps api \
  bash -lc 'cd /app/database && alembic upgrade head'

say "إقلاع الـ API والواجهة..."
"${COMPOSE[@]}" --profile core --profile app up -d

say "انتظار جاهزية الـ API..."
for _ in $(seq 1 90); do
  if curl -fsS http://127.0.0.1:8000/api/v1/system/health/live >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
curl -fsS http://127.0.0.1:8000/api/v1/system/health/live >/dev/null 2>&1 \
  || fail "الـ API لا يستجيب. راجع: docker logs soc-api"

say "إنشاء حساب المسؤول الأول (مرة واحدة)..."
admin_output="$("${COMPOSE[@]}" --profile app exec -T api \
  python -m app.cli create-user \
  --username admin \
  --email admin@localhost \
  --full-name "Platform Administrator" \
  --generate 2>&1 || true)"
printf '%s\n' "$admin_output"

say "اكتمل التثبيت."
printf '%s\n' \
  "  الواجهة:        http://localhost:5173" \
  "  الـ API:        http://localhost:8000" \
  "  Swagger:       http://localhost:8000/docs" \
  "  صحة النظام:    http://localhost:8000/api/v1/system/health" \
  "" \
  "  إن ظهر أن الحساب موجود مسبقاً، سجّل الدخول باسم admin وكلمة السر السابقة." \
  "  لإعادة تعيينها: docker compose ... exec api python /app/scripts/reset_password.py --username admin"
