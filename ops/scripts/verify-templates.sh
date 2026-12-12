#!/usr/bin/env bash
# =============================================================================
# verify-templates.sh — يتحقق أن ما طُبِّق على Elasticsearch يطابق ملفات Git:
#   المكوّنات (component templates) sd*-*      القوالب (index templates) sd*-*
#   سياسات ILM           sd*-policy-*
# خروج 0 إن وُجدت كلها، 1 إن نقص أيٌّ منها (تُطبع المفقودات).
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
OPS_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

ES_URL="${ES_URL:-http://localhost:9200}"

if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl غير مثبّت." >&2
  exit 1
fi

# --- فحص أولي أن ES حيّ ------------------------------------------------------
if ! curl -sf "$ES_URL" >/dev/null 2>&1 && ! curl -sf "$ES_URL/_cluster/health" >/dev/null 2>&1; then
  echo "ERROR: Elasticsearch غير متاح على $ES_URL." >&2
  echo "       شغّله أولاً ثم أعد التحقق." >&2
  exit 2
fi

MISSING=0
# قائمة الملفات المتوقَّعة من المجلدات — حتى يكتشف السكربت إضافات مستقبلية تلقائياً
mapfile -t COMPONENTS < <(find "$OPS_DIR/elasticsearch/component-templates" -name '*.json' -type f -printf '%f\n' 2>/dev/null | sed 's/\.json$//' || true)
mapfile -t INDEX_TEMPLATES < <(find "$OPS_DIR/elasticsearch/index-templates" -name '*.json' -type f -printf '%f\n' 2>/dev/null | sed 's/\.json$//' || true)
mapfile -t ILM_POLICIES < <(find "$OPS_DIR/elasticsearch/ilm-policies" -name '*.json' -type f -printf '%f\n' 2>/dev/null | sed 's/\.json$//' || true)

# mac/BSD find لا تدعم -printf — بديل بواسطة Bash
if [ "${#COMPONENTS[@]}" -eq 0 ] && [ "${#INDEX_TEMPLATES[@]}" -eq 0 ] && [ "${#ILM_POLICIES[@]}" -eq 0 ]; then
  COMPONENTS=()
  INDEX_TEMPLATES=()
  ILM_POLICIES=()
  for f in "$OPS_DIR/elasticsearch/component-templates"/*.json; do
    [ -e "$f" ] && COMPONENTS+=("$(basename "$f" .json)")
  done
  for f in "$OPS_DIR/elasticsearch/index-templates"/*.json; do
    [ -e "$f" ] && INDEX_TEMPLATES+=("$(basename "$f" .json)")
  done
  for f in "$OPS_DIR/elasticsearch/ilm-policies"/*.json; do
    [ -e "$f" ] && ILM_POLICIES+=("$(basename "$f" .json)")
  done
fi

if [ "${#COMPONENTS[@]}" -gt 0 ]; then
  echo "[component templates]"
  for name in "${COMPONENTS[@]}"; do
    if curl -sf "$ES_URL/_component_template/$name" >/dev/null 2>&1; then
      echo "    OK   $name"
    else
      echo "    MISS $name"
      MISSING=1
    fi
  done
else
  echo "[component templates] (لا ملفات)"
fi

if [ "${#INDEX_TEMPLATES[@]}" -gt 0 ]; then
  echo "[index templates]"
  for name in "${INDEX_TEMPLATES[@]}"; do
    if curl -sf "$ES_URL/_index_template/$name" >/dev/null 2>&1; then
      echo "    OK   $name"
    else
      echo "    MISS $name"
      MISSING=1
    fi
  done
else
  echo "[index templates] (لا ملفات)"
fi

if [ "${#ILM_POLICIES[@]}" -gt 0 ]; then
  echo "[ilm policies]"
  for name in "${ILM_POLICIES[@]}"; do
    if curl -sf "$ES_URL/_ilm/policy/$name" >/dev/null 2>&1; then
      echo "    OK   $name"
    else
      echo "    MISS $name"
      MISSING=1
    fi
  done
else
  echo "[ilm policies] (لا ملفات)"
fi

echo "--------------------------------------------------------------"
if [ "$MISSING" -eq 0 ]; then
  echo "النتيجة: كل القوالب والسياسات مطبَّقة ✓"
  exit 0
else
  echo "النتيجة: عناصر ناقصة — شغّل ops/elasticsearch/bootstrap.sh أولاً."
  exit 1
fi
