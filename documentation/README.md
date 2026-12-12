# documentation — التوثيق

## الملفات

| الملف | المحتوى |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | ★ المعمارية الكاملة: 19 قسماً — المكوّنات، تدفّق البيانات، المخططات، التكامل، الاختبار، المخاطر |
| [ROADMAP.md](ROADMAP.md) | ★ خارطة التنفيذ: 117 مهمة في 13 مرحلة، كل مهمة قابلة للتنفيذ والاختبار مستقلة |
| [../database/SCHEMA.md](../database/SCHEMA.md) | ★ مخطط قاعدة البيانات: ERD الـ24 جدولاً، مرجع الأعمدة، العلاقات و`ON DELETE`، ما رُفض ولماذا |
| [../docker/PORTS.md](../docker/PORTS.md) | ★ جدول المنافذ: لمن يُنشر كل منفذ، ومن يتصل به، ولماذا |
| [../docker/VERIFICATION.md](../docker/VERIFICATION.md) | ★ معايير قبول البنية التحتية ونتائج فحصها |

> ⚠️ **ملفان باسم `SCHEMA.md` — وهذا مقصود لا سهو:** `database/SCHEMA.md`
> يصف **مخطط قاعدة البيانات** (الجداول والأعمدة والقيود)، و`documentation/SCHEMA.md`
> المخطَّط للمرحلة 3 يصف **مخطط الحدث الموحّد** (`normalized-event.v1`) حقلاً
> بحقل. الأول وصف تنفيذ، والثاني وصف عقد تسليم — وموضعهما مختلف لأن قارئهما
> مختلف.

## قواعد التوثيق

| القاعدة | السبب |
|---|---|
| العربية للشرح، الإنجليزية للمعرّفات والمخططات | مصطلحات تقنية دقيقة بلا ترجمة مُلتبِسة |
| لكل قرار: **القرار + المبرَّر + البديل المرفوض** | المناقشة تسأل "لماذا" لا "ماذا" |
| لا رقم بلا مصدر | كل مؤشر في اللوحة له استعلام مُوثَّق |
| ترقيم المهام يطابق الكود | كل مسار في الكود يقابل مهمة في الخارطة — يسهّل ربط الفصول بالكود في التقرير |

## ما يُضاف لاحقاً

| الملف | المحتوى | المرحلة |
|---|---|---|
| `SCHEMA.md` (في هذا المجلد) | شرح كل حقل في **الحدث الموحّد**، بالعربية والإنجليزية | 3 |
| `RUNBOOK.md` | دليل التشغيل والاستجابة للأعطال | 12 |
| `HANDOFF.md` | دليل تسليم للمشروعين 2 و3: كيف يستهلكون، أمثلة، ضمانات العقد | 11 |
| `decisions/` | سجل قرارات المعمارية (ADR) — قرار واحد لكل ملف | مستمر |
| `diagrams/` | مخططات Mermaid/PNG للتقرير والمناقشة | مستمر |

## القرارات المحسومة حتى الآن

| القرار | التاريخ | المكان |
|---|---|---|
| المخطط الموحّد = **ECS + جذر `soc.*`** | 2026-09-22 | ARCHITECTURE §8، §19 |
| Elasticsearch كمخزن وحيد للأحداث | 2026-09-22 | ARCHITECTURE §0 |
| PostgreSQL للبيانات الوصفية فقط | 2026-09-22 | ARCHITECTURE §4 |
| Graylog و Logstash خارج المسار الحرج | 2026-09-22 | ARCHITECTURE §14.4، §14.5 |
| Wazuh Indexer وDashboard اختياريان ببروفايل مستقل | 2026-11-14 | ARCHITECTURE §13، docker-compose.yml |
| التنبيه الأوّلي = مطابقة قاعدة مباشرة فقط | 2026-09-22 | ARCHITECTURE §11 |
| **فصل المنافذ الإدارية عن منافذ الاستقبال** | 2026-09-22 | ARCHITECTURE §13، [docker/PORTS.md](../docker/PORTS.md) |
| **لا كلمة سر نصّية — حارس `${VAR:?}` إلزامي** | 2026-09-22 | ARCHITECTURE §13، docker-compose.yml |
| **`--env-file` إلزامي في كل أمر Docker** | 2026-09-22 | [docker/README.md](../docker/README.md) |
| **استبعاد Graylog و MongoDB و Logstash** | 2026-09-22 | [docker/README.md](../docker/README.md) |
| **`514/udp` مملوك لـ syslog-ng وحده** | 2026-09-22 | [docker/PORTS.md](../docker/PORTS.md) |
| **المخطط كاملاً الآن (24 جدولاً) لا جدولاً لكل مرحلة** | 2026-09-22 | [database/SCHEMA.md](../database/SCHEMA.md) §10 |
| **تهجيران يتبعان الاعتماديات لا مراحل العمل** | 2026-09-22 | [database/README.md](../database/README.md) |
| **القيم مُجمَّدة نصاً في التهجيرات، والرقابة اختبار انحراف** | 2026-09-22 | [database/SCHEMA.md](../database/SCHEMA.md) §10 |
| **البذر يستعيد البنية ولا يمسّ السياسة** | 2026-09-22 | [database/SCHEMA.md](../database/SCHEMA.md) §9 |
| **التنبيه لا يُحذف ناعماً — حالته تُعبّر عن نهايته** | 2026-09-22 | [database/SCHEMA.md](../database/SCHEMA.md) §8 |
| **`risk_score` مخزَّن لا محسوب، و`assets` بلا أعمدة مشتقّة** | 2026-09-22 | ARCHITECTURE §4.2، [database/SCHEMA.md](../database/SCHEMA.md) §8 |
| **سياسة RBAC في الكود (`constants.py`)، وملفات `authentication/` مُولَّدة منها** | 2026-09-22 | [authentication/README.md](../authentication/README.md)، `backend/app/db/policy_export.py` |
| **رمز الوصول لا يحمل الصلاحيات ولا الأدوار — `sub` و`jti` فقط** | 2026-09-22 | `backend/app/core/dependencies.py` |
| **رمز التجديد في جسم الاستجابة لا في كوكي `HttpOnly`** | 2026-09-22 | [authentication/README.md](../authentication/README.md)، `modules/authentication/schemas.py` |
| **تقديم رمز تجديد مُبطَل يُبطل كل جلسات الحساب** | 2026-09-22 | `modules/authentication/service.py` |
| **القفل لا يقطع الجلسات القائمة — التعطيل يقطعها** | 2026-09-22 | `backend/app/core/dependencies.py` |
| **أول مسؤول بأمر CLI لا بمسار API** | 2026-09-22 | [authentication/README.md](../authentication/README.md)، `backend/app/cli.py` |
| **ترويسة `WWW-Authenticate` على 401 وحدها — لا على 403 ولا 423** | 2026-09-22 | `backend/app/core/exceptions.py` |
| **`0003` تهجير استبدال قيد لا إنشاء جدول — فيصير عدد التهجيرات ثلاثة** | 2026-09-22 | [database/SCHEMA.md](../database/SCHEMA.md) §10 |
