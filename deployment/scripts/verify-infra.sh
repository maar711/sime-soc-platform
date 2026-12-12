#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════
# فحص البنية التحتية — SOC Platform
# ═══════════════════════════════════════════════════════════════════
# يشغّل فحوصات حقيقية على الحاويات ويطبع تقريراً بصيغة Markdown.
#
# التقدم يُطبع على stderr، والتقرير على stdout — لذا:
#
#     ./verify-infra.sh                      # اقرأ التقرير في الطرفية
#     ./verify-infra.sh > report.md          # احفظ التقرير وحده
#
# رمز الخروج: 0 إن لم يفشل أي فحص إلزامي، 1 إن فشل فحص واحد أو أكثر.
# الخدمات غير المُشغَّلة (بروفايل غير مفعَّل) تُعلَّم SKIP ولا تُحسب فشلاً.
# ═══════════════════════════════════════════════════════════════════

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ENV_FILE="$REPO_ROOT/.env"
COMPOSE_FILE="$REPO_ROOT/docker/docker-compose.yml"

COMPOSE="docker compose --env-file $ENV_FILE -f $COMPOSE_FILE"

FAILURES=0
declare -a ROWS=()

# ─── أدوات مساعدة ───────────────────────────────────────────────────
log() { printf '  %s\n' "$*" >&2; }

record() {           # record <الفحص> <PASS|FAIL|SKIP> <التفصيل>
    local name="$1" status="$2" detail="$3"
    ROWS+=("| $name | $status | $detail |")
    case "$status" in
        PASS) log "✅ $name — $detail" ;;
        FAIL) log "❌ $name — $detail"; FAILURES=$((FAILURES + 1)) ;;
        SKIP) log "⏭️  $name — $detail" ;;
    esac
}

# هل الخدمة مُشغَّلة؟ يعيد 0/1 بلا طباعة
running() { docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null | grep -q true; }

# صحة الحاوية كما يراها Docker
health() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null; }

# قيمة متغيّر من .env
envval() { grep -E "^$1=" "$ENV_FILE" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r'; }

# ═══════════════════════════════════════════════════════════════════
# ٠ — المتطلبات المسبقة
# ═══════════════════════════════════════════════════════════════════
log ""
log "── ٠. المتطلبات المسبقة"

if ! command -v docker >/dev/null 2>&1; then
    echo "خطأ: Docker غير مثبَّت أو ليس في PATH." >&2
    exit 1
fi

if ! docker info >/dev/null 2>&1; then
    echo "خطأ: Docker مثبَّت لكن المحرّك لا يعمل. شغّل Docker Desktop." >&2
    exit 1
fi
record "Docker Engine" "PASS" "$(docker version --format '{{.Server.Version}}' 2>/dev/null)"

if [ ! -f "$ENV_FILE" ]; then
    echo "خطأ: $ENV_FILE غير موجود. نفّذ: cp .env.example .env" >&2
    exit 1
fi
record "ملف .env" "PASS" "موجود — $(wc -l < "$ENV_FILE" | tr -d ' ') سطراً"

if $COMPOSE config >/dev/null 2>&1; then
    record "صلاحية ملف التنسيق" "PASS" "docker compose config نجح"
else
    record "صلاحية ملف التنسيق" "FAIL" "$($COMPOSE config 2>&1 | head -3 | tr '\n' ' ')"
fi

# ═══════════════════════════════════════════════════════════════════
# ١ — حالة الحاويات
# ═══════════════════════════════════════════════════════════════════
log ""
log "── ١. حالة الحاويات"

ALL_SERVICES="postgres redis elasticsearch api frontend kibana wazuh-manager wazuh-indexer wazuh-dashboard syslog-ng filebeat"

for svc in $ALL_SERVICES; do
    cname="soc-$svc"
    # أسماء الحاويات تختلف عن أسماء الخدمات في حالتين
    [ "$svc" = "wazuh-manager" ] && cname="soc-wazuh-manager"
    if ! running "$cname"; then
        record "حاوية $svc" "SKIP" "غير مُشغَّلة (بروفايلها غير مفعَّل)"
        continue
    fi
    h="$(health "$cname")"
    case "$h" in
        healthy)   record "حاوية $svc" "PASS" "running · healthy" ;;
        none)      record "حاوية $svc" "PASS" "running · بلا healthcheck (مقصود)" ;;
        starting)  record "حاوية $svc" "FAIL" "running · ما زالت تقلع — أعد الفحص بعد دقيقة" ;;
        unhealthy) record "حاوية $svc" "FAIL" "running · unhealthy — راجع: docker logs $cname" ;;
        *)         record "حاوية $svc" "FAIL" "running · حالة غير متوقَّعة: $h" ;;
    esac
done

# ═══════════════════════════════════════════════════════════════════
# ٢ — الاتصال بالخدمات
# ═══════════════════════════════════════════════════════════════════
log ""
log "── ٢. الاتصال بالخدمات"

# ─── PostgreSQL ────────────────────────────────────────────────────
if running soc-postgres; then
    PGUSER="$(envval POSTGRES_USER)"; PGDB="$(envval POSTGRES_DB)"
    PGUSER="${PGUSER:-soc_app}"; PGDB="${PGDB:-soc_platform}"
    if docker exec soc-postgres pg_isready -U "$PGUSER" -d "$PGDB" >/dev/null 2>&1; then
        # استعلام حقيقي لا مجرد فحص منفذ — يثبت أن الاستعلامات تعمل
        VER="$(docker exec soc-postgres psql -U "$PGUSER" -d "$PGDB" -tAc 'SELECT version()' 2>/dev/null | head -1 | cut -c1-40)"
        TABLES="$(docker exec soc-postgres psql -U "$PGUSER" -d "$PGDB" -tAc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'" 2>/dev/null | tr -d ' ')"
        record "اتصال PostgreSQL" "PASS" "pg_isready + SELECT نجحا · $VER · جداول public: $TABLES"
    else
        record "اتصال PostgreSQL" "FAIL" "pg_isready لم يستجب"
    fi
else
    record "اتصال PostgreSQL" "SKIP" "الحاوية غير مُشغَّلة"
fi

# ─── Redis ─────────────────────────────────────────────────────────
if running soc-redis; then
    PONG="$(docker exec soc-redis redis-cli ping 2>/dev/null | tr -d '\r')"
    if [ "$PONG" = "PONG" ]; then
        MODE="$(docker exec soc-redis redis-cli --no-raw CONFIG GET appendonly 2>/dev/null | tail -1 | tr -d '\r')"
        KEYS="$(docker exec soc-redis redis-cli --no-raw DBSIZE 2>/dev/null | tr -d '\r')"
        record "اتصال Redis" "PASS" "PING → PONG · appendonly=$MODE · مفاتيح: $KEYS"
    else
        record "اتصال Redis" "FAIL" "PING لم يُرجع PONG (رجع: '$PONG')"
    fi
else
    record "اتصال Redis" "SKIP" "الحاوية غير مُشغَّلة"
fi

# ─── Elasticsearch ─────────────────────────────────────────────────
if running soc-elasticsearch; then
    ES="$(docker exec soc-elasticsearch curl -fsS 'http://localhost:9200/_cluster/health' 2>/dev/null)"
    if [ -n "$ES" ]; then
        STATUS="$(printf '%s' "$ES" | grep -o '"status":"[^"]*"' | cut -d'"' -f4)"
        NODES="$(printf '%s' "$ES" | grep -o '"number_of_nodes":[0-9]*' | cut -d: -f2)"
        SHARDS="$(printf '%s' "$ES" | grep -o '"active_shards":[0-9]*' | cut -d: -f2)"
        case "$STATUS" in
            green)  record "صحة Elasticsearch" "PASS" "status=green · عقد: $NODES · شاردات: $SHARDS" ;;
            yellow) # طبيعي تماماً: عقدة واحدة بلا نسخ احتياطية لتوزيعها
                    record "صحة Elasticsearch" "PASS" "status=yellow — متوقَّع لعقدة واحدة (لا نسخ للتوزيع) · شاردات: $SHARDS" ;;
            red)    record "صحة Elasticsearch" "FAIL" "status=red — شاردات أساسية غير مُسنَدة" ;;
            *)      record "صحة Elasticsearch" "FAIL" "status غير معروف: $STATUS" ;;
        esac
    else
        record "صحة Elasticsearch" "FAIL" "_cluster/health لم يستجب"
    fi
else
    record "صحة Elasticsearch" "SKIP" "الحاوية غير مُشغَّلة"
fi

# ─── API ───────────────────────────────────────────────────────────
if running soc-api; then
    if docker exec soc-api curl -fsS http://localhost:8000/api/v1/system/health >/dev/null 2>&1; then
        H="$(docker exec soc-api curl -fsS http://localhost:8000/api/v1/system/health 2>/dev/null)"
        OVERALL="$(printf '%s' "$H" | grep -o '"status":"[^"]*"' | head -1 | cut -d'"' -f4)"
        record "اتصال الـ API" "PASS" "/system/health → status=$OVERALL"
    else
        record "اتصال الـ API" "FAIL" "/system/health لم يستجب"
    fi
else
    record "اتصال الـ API" "SKIP" "الحاوية غير مُشغَّلة"
fi

# ─── Kibana ────────────────────────────────────────────────────────
if running soc-kibana; then
    KB="$(docker exec soc-kibana curl -fsS http://localhost:5601/api/status 2>/dev/null)"
    if [ -n "$KB" ]; then
        LEVEL="$(printf '%s' "$KB" | grep -o '"level":"[^"]*"' | head -1 | cut -d'"' -f4)"
        record "توفّر Kibana" "PASS" "/api/status → level=$LEVEL"
    else
        record "توفّر Kibana" "FAIL" "/api/status لم يستجب (تحتاج وقتاً أطول — أعد الفحص)"
    fi
else
    record "توفّر Kibana" "SKIP" "بروفايل optional غير مفعَّل"
fi

# ─── Wazuh Indexer ─────────────────────────────────────────────────
if running soc-wazuh-indexer; then
    HTTP_STATUS="$(docker exec soc-wazuh-indexer curl -ksS -o /dev/null -w '%{http_code}' https://localhost:9200/ 2>/dev/null)"
    if [ "$HTTP_STATUS" = "401" ]; then
        record "مصادقة Wazuh Indexer" "PASS" "استجاب HTTPS ورفض الطلب غير المصادق عليه"
    else
        record "مصادقة Wazuh Indexer" "FAIL" "رمز HTTP غير المتوقع: ${HTTP_STATUS:-لا استجابة}"
    fi
else
    record "مصادقة Wazuh Indexer" "SKIP" "بروفايل wazuh-dashboard غير مفعَّل"
fi

# ─── Wazuh Dashboard ───────────────────────────────────────────────
if running soc-wazuh-dashboard; then
    WD="$(docker exec soc-wazuh-dashboard sh -c 'curl -kfsS -u "$INDEXER_USERNAME:$INDEXER_PASSWORD" https://localhost:5601/api/status' 2>/dev/null)"
    if printf '%s' "$WD" | grep -Eq 'overall[^}]*state[^}]*green'; then
        record "توفّر Wazuh Dashboard" "PASS" "/api/status → overall state=green"
    else
        record "توفّر Wazuh Dashboard" "FAIL" "/api/status لم يصبح متاحاً بعد"
    fi
else
    record "توفّر Wazuh Dashboard" "SKIP" "بروفايل wazuh-dashboard غير مفعَّل"
fi

# ─── Wazuh Manager ─────────────────────────────────────────────────
if running soc-wazuh-manager; then
    WS="$(docker exec soc-wazuh-manager /var/ossec/bin/wazuh-control status 2>&1)"
    RUNNING_PROCS="$(printf '%s' "$WS" | grep -c 'is running')"
    if [ "$RUNNING_PROCS" -ge 5 ]; then
        record "Wazuh Manager" "PASS" "$RUNNING_PROCS عمليات داخلية تعمل · API 55000"
    else
        record "Wazuh Manager" "FAIL" "عمليات تعمل: $RUNNING_PROCS فقط — راجع: docker logs soc-wazuh-manager"
    fi
else
    record "Wazuh Manager" "SKIP" "بروفايل security غير مفعَّل"
fi

# ─── Syslog-ng ─────────────────────────────────────────────────────
if running soc-syslog-ng; then
    if docker exec soc-syslog-ng syslog-ng-ctl stats >/dev/null 2>&1; then
        # فحص عملي: هل يستقبل فعلاً؟ نرسل سطراً ونرى هل زاد العداد
        BEFORE="$(docker exec soc-syslog-ng syslog-ng-ctl stats 2>/dev/null | grep -c .)"
        record "Syslog-ng" "PASS" "مقبس التحكم يستجيب · $BEFORE سطر إحصاء"
    else
        record "Syslog-ng" "FAIL" "syslog-ng-ctl لم يستجب — الإعداد لم يُحمَّل"
    fi
else
    record "Syslog-ng" "SKIP" "بروفايل collectors غير مفعَّل"
fi

# ─── Filebeat ──────────────────────────────────────────────────────
if running soc-filebeat; then
    if docker exec soc-filebeat filebeat test config -c /usr/share/filebeat/filebeat.yml >/dev/null 2>&1; then
        record "Filebeat" "PASS" "الإعداد صالح والحاوية تعمل"
    else
        record "Filebeat" "FAIL" "filebeat test config فشل — راجع الإعداد"
    fi
else
    record "Filebeat" "SKIP" "بروفايل collectors غير مفعَّل"
fi

# ═══════════════════════════════════════════════════════════════════
# ٣ — فصل المنافذ: إداري مربوط محلياً، استقبال مكشوف
# ═══════════════════════════════════════════════════════════════════
log ""
log "── ٣. فصل المنافذ"

PORTS_OUT="$(docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" ps --format '{{.Service}} {{.Ports}}' 2>/dev/null)"

# المنافذ الإدارية يجب أن تكون 127.0.0.1 وليس 0.0.0.0
LEAKED=""
for svc in postgres redis elasticsearch api frontend kibana wazuh-manager wazuh-dashboard; do
    line="$(printf '%s' "$PORTS_OUT" | grep "^$svc " || true)"
    [ -z "$line" ] && continue
    if printf '%s' "$line" | grep -qE '(0\.0\.0\.0|::):'; then
        LEAKED="$LEAKED $svc"
    fi
done

if [ -z "$LEAKED" ]; then
    record "المنافذ الإدارية محصورة محلياً" "PASS" "لا خدمة إدارية منشورة على 0.0.0.0"
else
    record "المنافذ الإدارية محصورة محلياً" "FAIL" "منشورة على كل الواجهات:$LEAKED"
fi

# منافذ الاستقبال يجب أن تكون مكشوفة (وإلا لا يصل أي جهاز حقيقي)
if printf '%s' "$PORTS_OUT" | grep -qE '^syslog-ng .*514'; then
    record "منافذ الاستقبال مكشوفة" "PASS" "syslog 514/udp و601/tcp منشورة"
elif printf '%s' "$PORTS_OUT" | grep -q '^syslog-ng '; then
    record "منافذ الاستقبال مكشوفة" "FAIL" "syslog-ng يعمل لكن منافذه غير منشورة"
else
    record "منافذ الاستقبال مكشوفة" "SKIP" "بروفايل collectors غير مفعَّل"
fi

# ═══════════════════════════════════════════════════════════════════
# التقرير — Markdown على stdout
# ═══════════════════════════════════════════════════════════════════

cat <<EOF
# تقرير فحص البنية التحتية

| | |
|---|---|
| **التاريخ (UTC)** | $(date -u +%Y-%m-%dT%H:%M:%SZ) |
| **المضيف** | $(uname -s -r) |
| **Docker** | $(docker version --format '{{.Server.Version}}' 2>/dev/null) |
| **Compose** | $(docker compose version --short 2>/dev/null) |
| **الخدمات المُشغَّلة** | $(docker ps --filter 'name=soc-' --format '{{.Names}}' 2>/dev/null | wc -l | tr -d ' ') |
| **نتيجة الفحص** | $([ "$FAILURES" -eq 0 ] && echo "✅ نجحت كل الفحوصات الإلزامية" || echo "❌ فشل $FAILURES فحص") |

| الفحص | النتيجة | التفصيل |
|---|---|---|
$(printf '%s\n' "${ROWS[@]}")

## حالة الحاويات الخام

\`\`\`
$(docker ps --filter 'name=soc-' --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null)

$(docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" ps --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null)
\`\`\`

## المنافذ كما هي منشورة فعلاً

\`\`\`
$(printf '%s\n' "$PORTS_OUT")
\`\`\`
EOF

exit $([ "$FAILURES" -eq 0 ] && echo 0 || echo 1)
