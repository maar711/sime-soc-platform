# docker — البنية التحتية

## ⚠️ اقرأ هذا أولاً: ملف المتغيّرات

`.env` يعيش في **جذر المستودع** — وCompose يبحث عنه بجانب ملف التنسيق.
لذلك يجب تمريره صراحةً:

```bash
cd docker
docker compose --env-file ../.env --profile core --profile app up -d
```

**لماذا لا نضع نسخة ثانية هنا؟** لأن `.env` يُقرأ أيضاً بواسطة
`core/config.py` للتشغيل المحلي. نسختان تعنيان تباعداً صامتاً: تعدّل إحداهما
ويقرأ الطرف الآخر الأخرى، فتقضي ساعتين في تشخيص "لماذا لا يتغيّر شيء".

**وماذا لو نسيت `--env-file`؟** يفشل التشغيل فوراً برسالة تشرح الأمر الصحيح:

```
required variable POSTGRES_PASSWORD is missing a value: POSTGRES_PASSWORD is
required (see docker/README.md - pass --env-file ../.env)
```

هذا مقصود. البديل — قيمة افتراضية مكتوبة في الملف — يعني أن المنصة تقلع
بكلمة سر يعرفها كل من قرأ المستودع، وأن تنسى تغييرها في الإنتاج. **كلمة سر
افتراضية "مؤقتة" لا تُغيَّر أبداً** — وهذا أشهر سبب لاختراق مشاريع التخرّج.

---

## استكشاف الأعطال عند أول تشغيل

### الفحص الذي يعمل بلا محرّك Docker

هذا الأمر يحلّل ملف التنسيق **محلياً** ولا يحتاج Docker Desktop يعمل.
فهو يفصل بين "خطأ نحوي في الملف" و"المحرّك مغلق":

```bash
docker compose --env-file ../.env config > /dev/null
```

- **طبع لا شيء** → الملف سليم، والمشكلة أن Docker Desktop مغلق.
- **طبع خطأً** → انسخه كاملاً؛ السطر الأول يسمّي الخدمة والحقل المسؤول.

وللتأكد من حالة المحرّك مباشرةً:

```bash
docker info
```

### الأعراض الشائعة

| العَرَض | السبب | الحل |
|---|---|---|
| `error during connect ... Is the docker daemon running?` | Docker Desktop مغلق | شغّله وانتظر حتى يصبح رمزه أخضر في شريط المهام |
| `required variable POSTGRES_PASSWORD is missing` | `.env` غير موجود أو `--env-file` منسي | `cp .env.example .env` ثم مرّر `--env-file ../.env` |
| `services.X.env_file must be a string or a list of strings` | Compose أقدم من دعم الشكل الكائني | أُصلح في هذا المستودع — الشكل بسيط الآن |
| `port is already allocated` | خدمة أخرى تستخدم المنفذ (PostgreSQL محلي مثلاً) | غيّر `HOST_POSTGRES_PORT` في `.env` أو أوقف الخدمة المتعارضة |
| `no matching manifest for linux/amd64` | صورة بلا بناء لمعماريتك | صورة Wazuh وElasticsearch تحتاج Linux containers لا Windows containers |
| حاوية `unhealthy` بلا سبب ظاهر | غالباً بداية بطيئة لا عطل | `docker logs <اسم-الحاوية>` وانتظر انتهاء `start_period` |

### تحقّق من أول ثلاثة أشياء قبل أي شيء

```bash
docker info                                    # ١. المحرّك يعمل؟
docker compose --env-file ../.env config > /dev/null   # ٢. الملف سليم؟
docker compose --env-file ../.env ps            # ٣. ما الذي يعمل فعلاً؟
```

## البروفايلات

لا تُشغِّل كل شيء دفعة واحدة. كل بروفايل يخدم غرضاً:

| البروفايل | الخدمات | متى |
|---|---|---|
| `core` | postgres، redis، elasticsearch | دائماً — الطبقة الأساسية |
| `app` | api، frontend | دائماً — التطبيق |
| `security` | wazuh-manager | عند العمل على الفك والقواعد |
| `collectors` | syslog-ng، filebeat | عند العمل على التجميع |
| `optional` | kibana | تحقيق نصي فقط |
| `wazuh-dashboard` | wazuh-indexer، wazuh-dashboard، مولّد الشهادات ومهيّئ صلاحياتها | إدارة Wazuh وواجهة تنبيهاته |

### أوامر التشغيل

```bash
cd docker
cp ../.env.example ../.env                    # ① خطوة إلزامية أولى

# الأساس + التطبيق
docker compose --env-file ../.env --profile core --profile app up -d

# + التجميع
docker compose --env-file ../.env --profile core --profile app --profile collectors up -d

# العرض الكامل (كل الطبقات، بلا Kibana)
docker compose --env-file ../.env --profile core --profile app \
               --profile security --profile collectors up -d

# + Kibana للتحقيق
docker compose --env-file ../.env --profile core --profile optional up -d

# Wazuh Dashboard (اختياري، يضيف مخزناً منفصلاً ويستهلك ذاكرة إضافية)
powershell -ExecutionPolicy Bypass -File .\wazuh\prepare-dashboard.ps1
docker compose --env-file ../.env --profile security --profile wazuh-dashboard run --rm --no-deps wazuh-certs-generator
$env:WAZUH_INDEXER_URL = 'https://wazuh.indexer:9200'
docker compose --env-file ../.env --profile core --profile app --profile security --profile collectors --profile optional --profile wazuh-dashboard up -d
Remove-Item Env:\WAZUH_INDEXER_URL
```

تُنشئ خطوة PowerShell كلمات مرور عشوائية محلياً وتولّد بصماتها باستخدام
Python bcrypt المحلي، مع الرجوع إلى أداة Wazuh Indexer عند الحاجة؛ لا تُطبع
كلمات المرور. تبقى الأسرار في `.env` المحلي
والإعدادات المولّدة داخل `docker/wazuh/generated/`، وكلاهما مستثنى من Git.
تُولَّد الشهادات مرة واحدة وتُحفظ في volume دائم. افتح Kibana على
`http://127.0.0.1:5601` وWazuh Dashboard على `https://localhost:5602`.
المتصفح سيحذّر من شهادة Wazuh الذاتية؛ هذا متوقع في بيئة التطوير المحلية.
تسجيل Wazuh Dashboard هو `admin`، وكلمة مروره موجودة في
`WAZUH_INDEXER_PASSWORD` داخل `.env` المحلي. ضبط `WAZUH_INDEXER_URL`
أثناء أمر التشغيل فقط يمنع محاولة Manager الاتصال بفهرس Wazuh عند تشغيل
بروفايل `security` وحده.

### أوامر الإطفاء

```bash
cd docker

# إطفاء الخدمات — البيانات تبقى في الأحجام
docker compose --env-file ../.env --profile core --profile app \
               --profile security --profile collectors down

# ⚠️ إطفاء مع مسح كل البيانات — بيئة نظيفة تماماً للعرض التجريبي
docker compose --env-file ../.env --profile core --profile app \
               --profile security --profile collectors down -v

# إطفاء خدمة واحدة
docker compose --env-file ../.env --profile collectors stop syslog-ng
```

### أوامر التشخيص

```bash
docker compose --env-file ../.env ps                    # الحالة
docker compose --env-file ../.env logs -f api           # سجلات خدمة
docker compose --env-file ../.env logs --tail=50 filebeat
docker exec -it soc-postgres psql -U soc_app -d soc_platform
docker exec -it soc-elasticsearch curl -s localhost:9200/_cluster/health?pretty
```

تعرض صفحة **سلامة النظام** فحوص PostgreSQL وRedis وElasticsearch والواجهة
الأمامية وWazuh Manager وSyslog-ng وFilebeat، إضافة إلى Kibana وWazuh
Indexer/Dashboard الاختيارية. الخدمات الاختيارية تظهر حالتها منفصلة ولا
تغيّر الحالة الإجمالية للنواة. نقطة Filebeat على `5066` داخلية بين الحاويات
فقط ولا تُنشر على المضيف. عند تفعيل Wazuh، يكتب Manager كل أحداث الوكلاء
إلى `archives.json` ويستوردها API إلى خط أحداث SIME؛ راقب مساحة volume
`wazuh-logs` لأن أرشفة كل الأحداث تزيد التخزين.

---

## الفحص الآلي

سكربت واحد يشغّل الفحوصات كلها ويطبع تقريراً بصيغة Markdown:

```bash
cd deployment/scripts
bash verify-infra.sh                      # اقرأ التقرير في الطرفية
bash verify-infra.sh > report.md          # احفظه للتقارير والمناقشة
```

> `bash verify-infra.sh` لا `./verify-infra.sh` — لأن صلاحية التنفيذ (exec
> bit) لا تنتقل عبر Git على Windows، فيفشل `./` بخطأ صلاحيات. النداء
> الصريح بـ `bash` يعمل في كل الحالات، ومعه `make verify`.

يفحص: حالة الحاويات، اتصال PostgreSQL (باستعلام حقيقي لا فحص منفذ)، Redis،
صحة Elasticsearch، الـ API، Kibana، Wazuh، Syslog-ng، Filebeat، وفصل
المنافذ الإدارية عن منافذ الاستقبال.

**رمز الخروج 0 إن نجحت كل الفحوصات الإلزامية، و1 إن فشل واحد منها** — فيصلح
للتشغيل في خط CI. الخدمات غير المُشغَّلة (بروفايل غير مفعَّل) تُعلَّم `SKIP`
لا `FAIL`.

---

## جدول المنافذ

**[PORTS.md](PORTS.md)** — كل منفذ موثّق: لمن يُنشر، ومن يتصل به، ولماذا.
وفيه تعارضان تجنّبناهما عن قصد (`514/udp` و`9200`).

الخلاصة: **منافذ إدارية على `127.0.0.1`، منافذ استقبال على `0.0.0.0`.**
يتحكّم بهما متغيّرا `SOC_BIND_ADDR` و`SOC_INGEST_BIND_ADDR`.

---

## حصّة الموارد

| الخدمة | الحد | المتوقَّع فعلياً |
|---|---|---|
| elasticsearch | 2g | ~1.5g (JVM نصف الحصة) |
| postgres | 1g | ~200m |
| redis | 768m | ~50m |
| wazuh-manager | 2g | ~1.5g |
| api | 1g | ~250m |
| frontend | 256m | ~30m |
| filebeat | 512m | ~80m |
| syslog-ng | 256m | ~20m |
| kibana | 1g | ~700m |
| wazuh-indexer | 2g | ~1.5g |
| wazuh-dashboard | 1g | ~700m |

**المجموع الكامل مع اللوحتين ≈ 12.5 GB.** تشغيل `core + app` وحدهما ≈ 4.3 GB.

### للعرض الأكاديمي

```bash
docker compose --env-file ../.env --profile core --profile app \
               --profile security --profile collectors up -d
```

≈ 7 GB — كل ما يحتاجه العرض معطَّلاً فيه Kibana فقط.

### على جهاز بذاكرة محدودة

خفّض حصة Elasticsearch: `ES_JAVA_OPTS=-Xms512m -Xmx512m` وحدّ الحاوية `1g`.
يعمل، لكن الفهرسة أبطأ — وهذا مقبول في التطوير.

---

## قرارات الخدمات: ما شُغِّل وما استُبعد

| الخدمة | القرار | المبرَّر |
|---|---|---|
| **Elasticsearch** | ✅ مُشغَّلة | مخزن الأحداث الوحيد في المعمارية |
| **PostgreSQL** | ✅ مُشغَّلة | البيانات الوصفية: مستخدمون، أصول، تنبيهات، تدقيق |
| **Redis** | ✅ مُشغَّلة | طابور، تخزين مؤقت، نبضات، نافذة إزالة التكرار |
| **Wazuh Manager** | ✅ مُشغَّلة | فك الترميز ومطابقة القواعد → التنبيه الأوّلي |
| **syslog-ng** | ✅ مُشغَّلة | استقبال Syslog من المصادر غير الوكيلية |
| **Filebeat** | ✅ مُشغَّلة | شحن الملفات إلى Elasticsearch |
| **Kibana** | ✅ ببروفايل `optional` | تحقيق نصي عميق. ليست في المسار الحرج — اللوحة عندنا |
| **Graylog** | ❌ **مستبعَدة** | مسؤوليتها تتقاطع مع Wazuh (فك ترميز + قواعد + تخزين) → **مصدرا حقيقة**. وتحتاج MongoDB و Elasticsearch، أي +2GB وخدمة إضافية لتكرار ما لدينا |
| **MongoDB** | ❌ **مستبعَدة** | تابعة لـ Graylog. وباستبعاد Graylog يستبعد سببها بالكامل |
| **Logstash** | ❌ **مستبعَدة** | JVM بـ ~1GB لا يفعل شيئاً لا يفعله Filebeat + مُطبِّعنا. يُضاف فقط عند ظهور حاجة تجهيز لا نغطيها |
| **Wazuh Indexer** | ⚙️ بروفايل `wazuh-dashboard` | مخزن OpenSearch منفصل؛ لا ينشر 9200 على المضيف. يكرر التخزين ويحتاج موارد إضافية |
| **Wazuh Dashboard** | ⚙️ بروفايل `wazuh-dashboard` | واجهة إدارة Wazuh، متاحة محلياً على `https://localhost:5602` |
| **MinIO** | ⏸️ مؤجَّلة | أرشيف السجل الخام البارد — تُضاف عند تجاوز حجم القرص (المرحلة 12) |
| **Kafka** | ⏸️ مؤجَّلة | قناة تسليم اختيارية للمشروعين 2 و3 (المهمة 109، اختيارية) |

Wazuh Indexer وElasticsearch يخزّنان في محركين منفصلين. فهرس Wazuh مخصص
للواجهة الرسمية، بينما تبقى بيانات SOC في Elasticsearch/PostgreSQL. لا
يوجد تعارض في منافذ المضيف لأن Wazuh Indexer داخلي وغير منشور؛ لكن تكرار
التخزين واستهلاك الموارد مقصودان عند تفعيل هذا البروفايل.

يظل Wazuh Dashboard اختيارياً لأنه يضيف مخزناً منفصلاً. عند الحاجة إليه،
يُفعَّل بالبروفايل الموثَّق أعلاه دون تغيير مسار سجلات SOC الأساسي.

---

## قرارات معمارية مُثبَّتة

| القرار | المبرَّر |
|---|---|
| **ملف تنسيق واحد ببروفايلات** لا عدة ملفات | الشبكات والأحجام معرَّفة مرّة واحدة. الملفات المتعددة تُنتج انحرافاً: تعدّل الشبكة في ملف وتنسى الآخر |
| **3 شبكات معزولة** | `soc-backend` و`soc-ingest` بـ `internal: true` — لا إنترنت ولا وصول متقاطع بين التجميع والتخزين. فقط Filebeat يعبر بينهما لأنه الجسر |
| **api ينتظر PG و Redis صحّيين فقط** | Elasticsearch يأخذ 60 ثانية للإقلاع — الانتظار المطلق يُبطئ كل تشغيل، والـ API يتعامل مع التأخير بنفسه ويُبلّغ عنه بصدق في `/system/health` |
| **frontend ينتظر api صحّياً** | ليس ترتيباً شكلياً: Nginx يُحلّ اسم `api` عند الإقلاع، فإن غاب، يرفض Nginx العمل أصلاً |
| **لا healthcheck لـ Filebeat** | لا يوفّر نقطة فحص، ويعمل في المقدمة — فإن مات خرجت الحاوية وأعادها `restart` تلقائياً. فحص شكلي ضجيج |
| **`stop_grace_period` لـ ES = 120s** | يفرّغ الفهارس من الذاكرة عند الإغلاق. القتل بعد 10 ثوانٍ يعني إعادة تشغيل بحالة شاردات غير نظيفة |
| **`action.auto_create_index` مقيَّد** | خطأ مطبعي في اسم فهرس كان يُنشئ فهرساً جديداً بصمت فيتشتّت البحث. الآن: `+.kibana*,-*` فقط |
| **`ingest.geoip.downloader` معطَّل** | الشبكة الداخلية بلا إنترنت — كان Elasticsearch يفشل بصمت ويغرق السجلات بأخطاء اتصال |
| **المجلدات التصريحية مُثبَّتة للقراءة** | تعديل مواصفة تطبيع أو سياسة RBAC بلا إعادة بناء الصورة |
| **`/var/log` المضيف غير مثبَّت** | على Windows/Docker Desktop يشير إلى WSL2 لا إلى جهازك → سجلات لا علاقة لها بالمراقبة. مصدر سجل خاطئ أسوأ من غياب مصدر |
| **منافذ التخزين مكشوفة محلياً** | للتطوير فقط — الجدول أدناه يشرح ما يُحذف في الإنتاج |

---

## ⚠️ تحذيرات الإنتاج

مضبوطات التطوير أدناه **يجب** تغييرها قبل أي نشر حقيقي:

| الإعداد | القيمة الحالية | المطلوب في الإنتاج |
|---|---|---|
| `xpack.security.enabled` | `false` | `true` + TLS + حساب محدود الصلاحية (لا `elastic`) |
| منافذ المضيف | منشورة على `127.0.0.1` | حذفها كلها — الوصول عبر الشبكة الداخلية فقط |
| `SOC_SECRET_KEY` | قيمة تطوير | `openssl rand -hex 32` |
| `POSTGRES_PASSWORD` | قيمة تطوير | مُولَّدة، عبر Docker Secrets |
| `SOC_ENV` | `development` | `production` — يعطّل `/docs` ويرفض السرّ الافتراضي |
| `SOC_CORS_ORIGINS` | `localhost` | النطاق الحقيقي فقط |
| `REDIS_PASSWORD` | فارغة | مُولَّدة + `--requirepass` |
| `WAZUH_API_VERIFY_TLS` | `false` | `true` |
| شهادات TLS | لا شيء | Wazuh و syslog-ng 6514 |
