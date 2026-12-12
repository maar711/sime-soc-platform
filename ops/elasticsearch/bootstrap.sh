#!/usr/bin/env bash
# =============================================================================
# bootstrap.sh — يطبّق كل أشكال فهارس SOC على Elasticsearch بترتيب صحيح:
#   1) سياسات ILM           2) المكوّنات (component templates)
#   3) القوالب (index templates)
# فُعِل بالـ PUT — تُنشأ أو تُستبدل — لذا إعادة التشغيل آمنة (idempotent).
# =============================================================================
set -euo pipefail

# مسار مجلد هذا السكربت (يعمل من أي مكان)
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ES_DIR="$SCRIPT_DIR"

# ES_URL قابلة للتجاوز — في docker-compose تُضبط للتطبيق هكذا
ES_URL="${ES_URL:-http://localhost:9200}"

if command -v curl >/dev/null 2>&1; then
  CURL="curl"
elif command -v wget >/dev/null 2>&1; then
  CURL="wget"   # fallback نادر — يحتاج تحويل الصيغة، الأفضل curl
else
  echo "ERROR: curl غير مثبّت. ثبّت curl ثم أعد التشغيل." >&2
  exit 1
fi

echo "==> Elasticsearch: $ES_URL"

# --- فحص أن ES حيٌّ — رسالة مفيدة وخروج غير صفري ---
wait_for_es() {
  local delay=${ES_WAIT_DELAY:-3}      # ثوانٍ بين المحاولات
  local tries=${ES_WAIT_TRIES:-20}     # عدد المحاولات (الافتراضي ~ دقيقة)
  local i=0
  until curl -sf "${ES_URL}/_cluster/health" -H 'Accept: application/json' >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge "$tries" ]; then
      echo "ERROR: Elasticsearch غير متاح على $ES_URL بعد $tries محاولة." >&2
      echo "       شغّل الخدمة أولاً (docker compose up -d) ثم أعد السكربت." >&2
      exit 1
    fi
    echo "    ...انتظار Elasticsearch (محاولة $i/$tries)..."
    sleep "$delay"
  done
  local status
  status=$(curl -sf "${ES_URL}/_cluster/health" -H 'Accept: application/json' | sed 's/.*"status":"\([^"]*\)".*/\1/' || true)
  echo "==> Elasticsearch جاهز (status: ${status:-unknown})."
}

# --- دالة PUT موحّدة مع فحص كل استجابة ---
# ملاحظة: ES 8.x يرفض تعليقات JSON (/* */) في جسم الطلب — نزيل كتلة التعليقات
# في رأس كل ملف (التوثيق العربي في Git) قبل الإرسال.
strip_comments() {
  awk '
    NR == 1 && /^[[:space:]]*\/\*/ { in_comment = 1 }
    in_comment {
      if ($0 ~ /^[[:space:]]*\*\//) in_comment = 0
      next
    }
    { print }
  ' "$1"
}
put_json() {
  local url="$1" file="$2"
  echo "    PUT $url   (ملف: $(basename "$file"))"
  local body out
  body=$(strip_comments "$file") || { echo "ERROR: تعذر قراءة $file" >&2; exit 1; }
  # احفظ جسم أخطاء HTTP أيضاً ليظهر سبب رفض Elasticsearch بدلاً من رسالة فارغة.
  out=$($CURL -sS -X PUT "$ES_URL$url" -H 'Content-Type: application/json' \
        --data-binary "$body") || {
    echo "ERROR: فشل PUT $url" >&2
    echo "       $out" >&2
    exit 1
  }
  # قبول acknowledged:true أو شهادات نجاح أخرى (PUT مجدّد يعيد acknowledged أيضاً)
  if ! echo "$out" | grep -qE '"acknowledged"[[:space:]]*:[[:space:]]*true'; then
    echo "ERROR: Elasticsearch لم يؤكِّد العملية ($url): $out" >&2
    exit 1
  fi
}

# ---------------------------------------------------------------------------
step_ilm() {
  echo "[1/3] سياسات ILM..."
  for f in "$ES_DIR"/ilm-policies/*.json; do
    [ -e "$f" ] || { echo "    (لا ملفات سياسات)" && return; }
    put_json "/_ilm/policy/$(basename "$f" .json)" "$f"
  done
}
step_components() {
  echo "[2/3] المكوّنات (component templates)..."
  for f in "$ES_DIR"/component-templates/*.json; do
    [ -e "$f" ] || { echo "    (لا مكوّنات)" && return; }
    put_json "/_component_template/$(basename "$f" .json)" "$f"
  done
}
step_index_templates() {
  echo "[3/3] القوالب (index templates)..."
  for f in "$ES_DIR"/index-templates/*.json; do
    [ -e "$f" ] || { echo "    (لا قوالب)" && return; }
    put_json "/_index_template/$(basename "$f" .json)" "$f"
  done
}

# ---------------------------------------------------------------------------
main() {
  wait_for_es
  step_ilm
  step_components
  step_index_templates
  echo "================================================================"
  echo "تم. للتأكد من التطابق شغّل:  ops/scripts/verify-templates.sh"
  echo "================================================================"
}

main "$@"
