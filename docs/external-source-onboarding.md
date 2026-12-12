# تجهيز المصادر الخارجية والوكلاء

هذه الخطوات تُجهز المنصة لإنتاج بيانات حقيقية من أجهزة خارجية. المنصة لا
تدعي أن المصدر يعمل حتى يثبت نبضة أو حدث في PostgreSQL.

## حالة بيئة VMnet8 الموثقة

- Ubuntu: عنوان `192.168.20.20`، استقبال SSH عبر UDP 514 موثّق؛ حدث failed
  password ظهر في `normalized_events` كـ `authentication_failure/failure`.
- OPNsense: عنوان الشبكة `192.168.20.1/24`، استقبال firewall عبر UDP 514
  وTCP 601 موثّق؛ حدث deny ظهر كـ `firewall_deny/failure`.
- VPN: استخدامه قائم؛ سجلاته تحتاج Remote Logging من OPNsense إلى 514 أو
  وكيل/collector آخر حتى يُثبت الحدث في PostgreSQL.

## تجهيز الاستقبال من الشبكتين المحليتين على Windows

عناوين واجهات جهاز المنصة التي جرى التحقق منها:

| الواجهة | عنوان جهاز المنصة | نطاق الشبكة |
|---|---|---|
| VMware VMnet8 | `192.168.20.1/24` | `192.168.20.0/24` |
| Ethernet | `192.168.200.122/23` | `192.168.200.0/23` |

تستمع منافذ الجمع المنشورة على واجهات المضيف. قواعد Windows Firewall
المقترحة تقتصر على هذين العنوانين ونطاقيهما؛ لا تفتح منافذ لوحة الإدارة أو
قواعد البيانات. Ethernet مُصنّف كشبكة عامة، لذلك النطاقات المحددة في القاعدة
مهمة. إذا تغيّرت عناوين DHCP، مرّر العناوين والشبكات الحالية إلى السكربت:

```powershell
.\scripts\enable-soc-ingest-firewall.ps1 `
  -LocalAddresses @('192.168.20.1', '192.168.200.122') `
  -RemoteNetworks @('192.168.20.0/24', '192.168.200.0/23')
```

شغّل PowerShell **كمسؤول** لتنفيذ السكربت. يمكن معاينة القواعد دون تطبيقها
باستخدام `-WhatIf`. تُفتح منافذ Syslog `514/UDP` و`601/TCP`، وWazuh
`1514/TCP`، و`1515/TCP` لتسجيل الوكلاء. بعد تسجيل الوكلاء، عطّل قاعدة
`SOC-Wazuh-Enroll-TCP-1515` من Windows Defender Firewall إذا لم تعد هناك
حاجة لإضافة وكلاء.

تأكد أن Docker Desktop يعمل بوضع Linux containers، ثم من جذر المشروع شغّل:

```powershell
docker compose --env-file .env -f docker\docker-compose.yml `
  --profile core --profile app --profile security --profile collectors up -d
docker compose --env-file .env -f docker\docker-compose.yml ps
```

لا يمكن إرسال سجلات حقيقية حتى تصبح الخدمات `healthy`/`running`. يستخدم
ملف `.env` المحلي القائم؛ لا تنشئ ملفاً آخر ولا تشارك محتواه. عنوان المدير
الذي تضبطه على الجهاز المصدر يعتمد على شبكته: `192.168.20.1` لـ VMnet8 أو
`192.168.200.122` لـ Ethernet.

### وسائل النقل المقترحة للمصادر السبعة

| نوع المصدر | وسيلة الإرسال إلى المنصة | الإعداد المطلوب |
|---|---|---|
| Windows | Wazuh Agent إلى `TCP 1514` (نقل إلى Wazuh Manager) | تثبيت الوكيل على جهاز Windows، تسجيله مرة واحدة على `TCP 1515` |
| Linux | Wazuh Agent إلى `TCP 1514` أو Syslog إلى `UDP 514`/`TCP 601` | تثبيت الوكيل أو إعداد rsyslog على الجهاز |
| أجهزة الشبكة | Syslog إلى `UDP 514` أو `TCP 601` | ضبط Remote Syslog على الجهاز إلى عنوان المنصة في شبكته |
| جدار الحماية/VPN | Syslog إلى `UDP 514` أو `TCP 601` | تفعيل فئات Firewall/Auth/VPN في إعداد Remote Syslog |
| خادم ويب | سجلات محلية عبر Filebeat أو Wazuh Agent | تثبيت مُجمِّع على خادم الويب وضبط مسارات access/error |
| تطبيق | ملفات JSON محلية عبر Filebeat | إخراج JSON سطر-لكل-حدث وضبط مسار الملف |
| قاعدة بيانات | سجلات تدقيق محلية عبر Filebeat أو Wazuh Agent | تفعيل سجل التدقيق وضبط مسار ملفه على الخادم |

**حدّ التنفيذ الحالي:** يستقبل Wazuh Manager أحداث الوكلاء على `1514/TCP`.
عند تشغيل بروفايل Wazuh، يكتب Manager كل الأحداث المفككة بصيغة JSON إلى
`archives/archives.json`؛ يقرأها API من volume للقراءة فقط ويمرر محتواها إلى
خط إدخال SIME المعتاد (سجل خام، تطبيع، تحقق، ثم تخزين). يحتفظ volume منفصل
بمؤشر القراءة حتى لا يعيد الإرسال بعد إعادة تشغيل API. تفعيل أرشفة كل الأحداث
يزيد استهلاك القرص؛ راقب حجم `wazuh-logs` على جهاز العرض.

ما زال Filebeat الحالي يضع رسائل Syslog في فهرس `soc-raw-*` فقط، ولا يمررها
إلى PostgreSQL وخط أحداث SIME، كما يوسم كل رسائل Syslog بـ
`source_type=network_device`. ولا يوجد Beats input مركزي على `5044`.

لهذا لا توجّه Filebeat من جهاز آخر إلى `5044`، ولا تفتح Elasticsearch أو
PostgreSQL للشبكة. دعم Wazuh يربط أحداث الوكلاء بخط SIME؛ أما Syslog المباشر
وبقية المصادر فتظل بحاجة إلى ربطها بخط SIME وتصنيفها قبل اعتبار تدفقها
مكتملًا.

## وكيل SIME كبديل لوكيل Wazuh

مجلد `agent/` يوفّر وكيلاً خفيفاً بلا Wazuh أو pip. يفكّ ترميز الصيغ الشائعة
محلياً (sshd، sudo، auditd، nginx/apache، FortiGate، Cisco ASA، PostgreSQL)
ويرسل حقول ECS جاهزة، ويجمع قنوات Sysmon/PowerShell/Defender على Windows،
ويراقب سلامة الملفات (FIM) بـSHA-256. ثبّته بـ`agent/install/install-*` ثم
اتبع `agent/README.md`؛ يظهر كمُجمِّع `sime-<hostname>` في صفحة المصادر.

## Windows

1. ثبّت Wazuh Agent 4.9.2 على الجهاز المصدر، مع مدير `192.168.20.1` في
   VMnet8 أو `192.168.200.122` في Ethernet؛ استخدم `TCP 1515` للتسجيل الأولي
   و`TCP 1514` للاتصال المستمر. سكربت
   `scripts/install-wazuh-agent-windows.ps1` يمرّر
   `WAZUH_AGENT_GROUP=windows` تلقائياً.
2. قنوات Security وSystem وApplication تأتي من `ossec.conf` المحلي للوكيل.
   لا تكررها في `agent.conf`؛ التكرار يشحن الحدث مرتين. مجموعة `windows`
   المركزية تضيف فقط: Sysmon (1/3/8/10/19/20/21)، PowerShell 4104،
   Defender (1116/1117/5001/5007/5010/5012)، TaskScheduler (106/200/201)،
   وFIM على مسارات النظام الحساسة.
3. يتطلب إرسال كل الأحداث أن يكون `logall_json` مفعّلاً في Wazuh Manager؛
   الإعداد الحالي يفعل ذلك ويُبقي `logall` النصّي معطّلاً.
4. يستورد API أحداث `archives.json` إلى خط SIME ويحفظ السجل الخام كاملاً؛
   تحقق من ظهور الحدث في شاشة الأحداث ومن مصدره `windows`.
5. المنصة لا تُرقّي كل قاعدة Wazuh مدمجة. راجع
   `WAZUH_ARCHIVE_MIN_ALERT_LEVEL` وقوائم السماح/المنع في `.env.example`،
   ثم راقب عدد التنبيهات لكل قاعدة قبل توسيع القائمة. القواعد المحلية في
   `rules/local_rules.xml` تستخدم `frequency/timeframe` للأحداث المتكررة.
6. بعد نجاح التسجيل، عطّل قاعدة Windows Firewall الخاصة بمنفذ `1515` إن لم
   تكن ستسجّل وكلاء آخرين.
7. تحقّق من القناة كاملة (للقراءة فقط) من جهاز المنصة:

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\verify-wazuh-channel.ps1
   ```

   يفحص حالة Manager، و`logall_json`، وتركيب القواعد والمجموعات، ونمو
   `archives.json`، ويعرض آخر سجلات الأرشيف مع `rule.id` و`rule.level`.

البديل المحلي هو [collect-windows-eventlogs.ps1](../collectors/windows/collect-windows-eventlogs.ps1)،
ويُشغّل من مهمة Windows مؤجلة؛ يتطلب عنوان API عبر HTTPS وشهادة موثوقة
وحساباً مخولاً بـ `events:write`.

## Linux

1. ثبّت Wazuh Agent وموديلات SSH/auditd.
2. فعّل مجالات `auth.log` و`audit.log`.
3. نفّذ محاولة SSH فاشلة، ويفضل 5 محاولات من IP واحد للاختبار.
4. تحقق من وجود حدث `authentication_failure` وقاعدة Rule ID 100001.

في حالة عدم استخدام وكيل Wazuh، أرسل rsyslog مباشرة:

```bash
sudo SOC_SYSLOG_DESTINATION=192.168.20.1 SOC_SYSLOG_PORT=514 \
  bash scripts/configure-linux-syslog.sh
```

تشغيل الوكيل من Ubuntu:

```bash
sudo WAZUH_MANAGER=192.168.20.1 WAZUH_AGENT_NAME=ubuntu-opennebula \
  bash scripts/install-wazuh-agent-linux.sh
```

السكربت يصل إلى المنافذ 1514 و1515 ويثبت الوكيل باسم المضيف؛ لا يرسل كلمة
مرور ولا يكتب بيانات اعتماد في المستودع.

## شبكة وجدار ونظام وويب وقاعدة بيانات

- الشبكة/Firewall: Syslog UDP 514 أو TCP 601 إلى syslog-ng.
- DNS/DHCP/VPN: أرسل سجلاتها إلى Syslog-ng بصيغة واضحة، أو ثبّتها كملفات
  وفعّل collector.
- Web: فعّل Filebeat nginx/apache وضيف مجلد access/error.
- قاعدة بيانات: فعّل pgAudit أو MySQL audit ومرّر السجلات عبر Filebeat.
- التطبيق: استخدم JSON واحد في كل سطر، بما فيه `timestamp` و`level` و`message`.

## OPNsense

من واجهة OPNsense:

1. افتح `System -> Settings -> Logging/targets`.
2. أضف Remote target على عنوان جهاز المنصة في نفس الشبكة: `192.168.20.1:514/UDP`
   لـ VMnet8 أو `192.168.200.122:514/UDP` لـ Ethernet.
3. فعّل Firewall, System, Auth وVPN logs حسب الموديلات المستخدمة.
4. أعد المحاولة: سجل deny أو login failed أو VPN rejected.

المنصة تقبل المنفذ UDP 514 وTCP 601؛ افتراضي Syslog OPNsense هو UDP.

لا يُظهر مصدر كـ active فقط لوجود صف إعداد؛ يعتمد `active/silent` على:

- نبضة Collector عبر `/sources/heartbeat/{collector_id}`
- أو آخر حدث فعلي في `LogSource.last_event_at`

## التعرّف على المصدر والمنافذ

الإدخال يدعم عائلات السجلات السبع: Windows وLinux وأجهزة الشبكة والجدران
النارية وخوادم الويب والتطبيقات وقواعد البيانات. يُعرَف المصدر من بيانات
الحدث الواردة (`source_type` واسم المضيف أو عنوانه) أو من `source_id`
المسجّل. لا يجري النظام مسحاً للشبكة ولا ينشئ أصولاً أو مصادر تلقائياً من
أجهزة غير مسجّلة.

اختبار الاتصال يختبر الوجهة المحددة فقط، ولا يبحث عن منافذ أخرى. عند ترك
المنفذ فارغاً يستخدم الاختبار منفذ المُجمِّع الافتراضي ويعيده في النتيجة:

| آلية الجمع | البروتوكول | المنفذ الافتراضي |
|---|---|---:|
| Wazuh Agent | TCP | 1514 |
| Syslog-ng | UDP | 514 |
| Syslog-ng | TCP | 601 |
| Syslog-ng | TLS | 6514 |
| Filebeat / Winlogbeat | TCP | 5044 |

منفذ TLS `6514` غير مفعّل في إعداد Syslog-ng الحالي حتى تُولَّد الشهادات.
والمنفذ `5044` يلزم فقط عند إعداد Beats input لاستقبال Beats؛ Filebeat في
هذه المنصة يقرأ ملفات محلية ولا يفتح مستمعاً على هذا المنفذ.

يجب تسجيل الأصل والمصدر وربطهما يدوياً قبل التفعيل؛ لا يكفي اكتشاف عنوان أو
منفذ وحده لإثبات أن السجلات تصل وتُعالَج.

## المشروع 2

أنشئ اشتراك `project_2` بقناة `pull_ndjson` أو `webhook`.
Webhook يحتاج مضيفاً مسموحاً وسراً HMAC طويلًا.

## المشروع 3

أنشئ اشتراكاً منفصلاً `project_3` بمؤشر مختلف.
عدم تفعيل مشروع لا يعطل المشروع الآخر؛ كل اشتراك يحمل `cursor` و`failures`.

## مستقبل اختبار مرجعي

```powershell
$env:SOC_TEST_WEBHOOK_SECRET = "<32-byte-test-secret>"
$env:SOC_TEST_WEBHOOK_PORT = "8090"
python scripts/handoff_receiver.py
```

المستقبِل يرفض التوقيع غير المطابق ويرفض JSON غير صالح ويكتب الدفعات إلى
`handoff-received.ndjson`.
