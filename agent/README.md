# SIME Endpoint Agent

وكيل خفيف يُثبَّت على أي جهاز Windows أو Linux داخل شبكة المنصة، يقرأ سجلات
الجهاز ويرسلها إلى منصة SIME عبر HTTPS/HTTP، فتظهر الأحداث في اللوحة وتظهر
صحة المصدر تلقائياً. لا يحتاج pip ولا Wazuh ولا Winlogbeat — Python 3.9+
فقط، ومعه مكتبة Python القياسية.

## ماذا يجمع؟

| المنصة | المصدر | النوع المرسل |
|---|---|---|
| Windows | Security / System / Application Event Log | `windows` |
| Windows | Sysmon / PowerShell / Defender / TaskScheduler / WMI Activity | `windows` |
| Windows | قنوات DNS/DHCP/RemoteAccess عند تفعيلها | `dns` / `dhcp` / `vpn` |
| Linux | `/var/log/auth.log` أو `/var/log/secure` | `linux` |
| Linux | `/var/log/syslog` أو `/var/log/messages` | `linux` |
| Linux | journald عبر `journalctl` | `linux` |
| Linux | nginx / apache access و error | `web_server` |
| Linux | BIND/unbound/dnsmasq/pihole | `dns` |
| Linux | ISC dhcpd / Kea DHCP | `dhcp` |
| Linux | OpenVPN / strongSwan / WireGuard | `vpn` |
| أي منصة | مسارات المراقبة في `fim.paths` (إضافات/تعديلات/حذف مع SHA-256) | `application` |
| أي منصة | أي ملف سجل تضيفه في `files` | حسب `source_type` |

الوكيل يفكّ ترميز الصيغ الشائعة محلياً (sshd، sudo، auditd، الحسابات،
nginx/apache، FortiGate، Cisco ASA، PostgreSQL/MySQL، وترويسة Syslog)
ويحوّل السطر إلى JSON منظّم قبل الإرسال — مثل مرحلة decode في وكيل Wazuh.
السطر الأصلي يبقى محفوظاً في `_sime.raw`، ولا يغيّر ذلك أي إعداد مطلوب.

---

## 1) تجهيز الخادم (مرة واحدة)

### أ. مفتاح الانضمام على الخادم (لا يُكتب على الأجهزة)

الوكيل لا يطلب رمزاً من المشغّل. عند أول تشغيل ينضم إلى المنصة ويحصل على
**رمز خاص بجهازه** مشتق من مفتاح على الخادم؛ المفتاح نفسه لا يغادر الخادم.

أسهل طريقة: شغّل `scripts/onboard-soc-agent.ps1` على الخادم؛ يولّد
`SIME_AGENT_TOKEN` تلقائياً ويكتبه في `.env`. أو أنشئه يدوياً:

Linux/macOS:
```bash
openssl rand -hex 32
```

Windows:
```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

### ب. أضفه إلى `.env` على خادم المنصة

```dotenv
SIME_AGENT_ENABLED=true
SIME_AGENT_TOKEN=<المفتاح-الذي-أنشأته>

# الانضمام التلقائي (افتراضي: مفعّل، ومن الشبكة الخاصة فقط)
SIME_AGENT_ENROLLMENT_ENABLED=true
SIME_AGENT_ENROLLMENT_LAN_ONLY=true
# اختياري: مفتاح انضمام مستقل بدل SIME_AGENT_TOKEN
SIME_AGENT_ENROLLMENT_KEY=
```

- لتعطيل الانضمام وإجبار الأجهزة على الرمز المشترك:
  `SIME_AGENT_ENROLLMENT_ENABLED=false`.
- أثناء تدوير المفتاح تبقى الرموز القديمة صالحة حتى تحدّد
  `SIME_AGENT_PREVIOUS_TOKEN=<الرمز-القديم>` أو يعيد الوكيل الانضمام تلقائياً.
- رمز كل جهاز مشتق من `agent_id`، لذا إعادة التثبيت تعيد نفس الرمز بلا تدخل.

### ج. أعد تشغيل المنصة

```bash
cd docker
docker compose --env-file ../.env --profile core --profile app up -d api agent-ingest
```

الخدمة `agent-ingest` مخصّصة للوكلاء فقط، وتُنشر على المنفذ **8081**، بينما تبقى
واجهة الإدارة على `127.0.0.1:8000` غير مكشوفة للشبكة. هذا هو المسار الموصى به.

إذا كنت تشغّل المنصة محلياً بدون Docker، شغّل تطبيق استقبال الوكلاء وحده
على واجهة الشبكة (يحتوي مسارات `/ingest/agent/*` فقط):
```bash
cd backend
uvicorn app.agent_ingest_app:app --host 0.0.0.0 --port 8081
```
يمكنك أيضاً تشغيل الـ API الكامل على `0.0.0.0:8000` للتطوير فقط، لكن لا تعرض
واجهة الإدارة للشبكة في الإنتاج.

### د. اسمح بالمنفذ من الشبكة المحلية فقط

Windows (شغّله كمسؤول):
```powershell
.\scripts\enable-soc-ingest-firewall.ps1
```

Linux (ufw):
```bash
sudo ufw allow from 192.168.0.0/16 to any port 8081 proto tcp
```

---

## 2) التثبيت على الجهاز

انسخ مجلد `agent/` كاملاً إلى الجهاز المستهدف (USB أو مشاركة شبكة أو `scp`)،
ثم نفّذ الأمر المناسب.

### اكتشاف الخادم تلقائياً (بدون IP أو منفذ)

إذا كان جهاز الوكيل على نفس الشبكة المحلية للمنصة، فلا حاجة لكتابة عنوان
الخادم: احذف الخيار `--server` (أو `-ServerUrl`) وسيبحث الوكيل في شبكات
الواجهات المحلية عن `/healthz` الخاص بخدمة `agent-ingest` ويتبنّى أول خادم
يتعرّف عليه. لا يُرسَل أي سرّ خلال الاكتشاف، ولا يُطلب منك كتابة رمز: الوكيل
ينضم تلقائياً بعد الاكتشاف ويحصل على رمز خاص بجهازه ويخزّنه محلياً.

- الاكتشاف يتم على بروتوكول HTTP فقط (المنفذ `8081` افتراضياً، و`8000`
  كبديل للتطوير)، ويكتفي بشبكة `/24` لكل واجهة. إن كان الخادم خلف HTTPS أو
  على شبكة موجَّهة (routed) فمرّر `--server https://...` صراحةً.
- بعد نجاح الاكتشاف يُكتب العنوان الفعلي في `agent.json`. استخدم
  `--server auto` إذا كان عنوان الخادم متغيّراً (DHCP) وتريد إعادة الاكتشاف
  عند كل تشغيل وعند فشل الاتصال.
- فحص يدوي سريع من جهاز الوكيل:
  ```bash
  PYTHONPATH=/opt/sime-agent python3 -m sime_agent discover
  ```

### Windows

شغّل PowerShell **كمسؤول**:

```powershell
# اكتشاف وانضمام تلقائي: لا عنوان ولا رمز مطلوب
cd C:\path\to\agent\install
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1

# أو حدّد الخادم صراحةً (HTTPS أو شبكة موجَّهة)
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 `
    -ServerUrl http://192.168.1.10:8081

# الوضع القديم: رمز مشترك صريح (اختياري)
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 `
    -ServerUrl http://192.168.1.10:8081 -Token <SIME_AGENT_TOKEN>
```

- يُثبَّت كـ **Scheduled Task** باسم `SIME Agent` يعمل بحساب `SYSTEM` عند كل
  إقلاع — وهذا لازم لقراءة Security Event Log.
- إذا لم يوجد Python 3.9+ يقوم المثبِّت بتنزيل Python Embeddable الرسمي مرة
  واحدة. إذا كان الجهاز بلا إنترنت، ثبّت Python يدوياً ومرّر
  `-PythonPath C:\Python312\python.exe -NoPythonDownload`.
- الملفات:
  - البرنامج: `C:\ProgramData\SIME\Agent`
  - الإعداد: `C:\ProgramData\SIME\agent.json`
  - الحالة والسجل: `C:\ProgramData\SIME\state\`
- للتحقق:
```powershell
Get-ScheduledTask -TaskName "SIME Agent"
Get-Content C:\ProgramData\SIME\state\agent.log -Tail 30
```

### Linux

```bash
# اكتشاف وانضمام تلقائي: لا عنوان ولا رمز مطلوب
cd /path/to/agent/install
sudo bash install-linux.sh

# أو حدّد الخادم صراحةً (HTTPS أو شبكة موجَّهة)
sudo bash install-linux.sh --server http://192.168.1.10:8081

# إعادة الاكتشاف عند كل تشغيل (عنوان خادم متغيّر)
sudo bash install-linux.sh --server auto

# الوضع القديم: رمز مشترك صريح (اختياري)
sudo bash install-linux.sh --token <SIME_AGENT_TOKEN>
```

- يُثبَّت كخدمة systemd باسم `sime-agent` وتعمل تلقائياً.
- الملفات:
  - البرنامج: `/opt/sime-agent`
  - الإعداد: `/etc/sime-agent/agent.json` (صلاحية `600`)
  - الحالة والسجل: `/var/lib/sime-agent/`
- للتحقق:
```bash
systemctl status sime-agent
journalctl -u sime-agent -n 50 --no-pager
```

### واجهة حالة الوكيل (لمالك الجهاز)

الوكيل يعمل كخدمة خلفية لا يراها المستخدم. لتأكيد أنه يعمل ومشاهدة حالته أثناء
الإيقاف/التشغيل، شغّل واجهة محلية على `127.0.0.1`:

```bash
# Linux
cd /opt/sime-agent
sudo python3 -m sime_agent ui --config /etc/sime-agent/agent.json --allow-control
```
```powershell
# Windows (أو من قائمة Start: "SIME Agent Status")
cd C:\ProgramData\SIME\Agent
python -m sime_agent ui --config C:\ProgramData\SIME\agent.json --allow-control
```

- تفتح `http://127.0.0.1:9080/` وتعرض: الحالة (تعمل/متوقفة)، آخر نبضة، الخادم،
  معرّف الوكيل، وعدد المصادر، مع أزرار تشغيل/إيقاف/إعادة تشغيل.
- على Windows يُنشئ المثبِّت اختصاراً في قائمة Start باسم **SIME Agent Status**
  ويشغّله تلقائياً بعد التثبيت (`-NoUI` لتعطيل ذلك).
- الواجهة **منفصلة عن الخدمة**: تظل تعرض «متوقفة» بعد إيقاف الوكيل.
- الاستماع على loopback فقط. أزرار التحكم تحتاج `--allow-control` وصلاحية
  إدارية (root / Administrator)؛ بدونها تعرض الأمر المطلوب.
- على خادم بلا واجهة رسومية استخدم `python3 -m sime_agent status` لعرض الحالة
  نصياً، أو `--json`.

---

## 3) التحقق من وصول الأحداث

1. انتظر دقيقة واحدة (نبضة الوكيل الأولى).
2. افتح المنصة → **مصادر السجلات / Sources health**. يجب أن يظهر:
   - مُجمِّع باسم `sime-<hostname>` بحالة نشطة.
   - مصادر مثل `Security @ <hostname>` أو `auth @ <hostname>`.
3. افتح **الأحداث** وابحث باسم الجهاز.

اختبار صريح يرسل حدثاً واحداً:
```bash
# Linux
cd /opt/sime-agent
sudo /usr/bin/python3 -m sime_agent test --config /etc/sime-agent/agent.json --send-test-event
```
```powershell
# Windows
cd C:\ProgramData\SIME\Agent
python -m sime_agent test --config C:\ProgramData\SIME\agent.json --send-test-event
```
سيظهر حدث من النوع `application` باسم `agent-selftest`.

---

## 4) الإعداد المتقدم

ملف الإعداد JSON. المثبِّتات تولّد نسخة صالحة، وهذه أهم الحقول:

```json
{
  "server_url": "http://192.168.1.10:8081",
  "token": "...",
  "agent_id": "sime-pc-01",
  "hostname": "",
  "state_dir": "/var/lib/sime-agent",
  "poll_interval_seconds": 5,
  "batch_size": 200,
  "heartbeat_interval_seconds": 60,
  "verify_tls": true,
  "windows": {
    "enabled": true,
    "channels": [
      "Security",
      "System",
      "Application",
      "Microsoft-Windows-DNS-Server/Audit",
      "Microsoft-Windows-DHCP-Server/Operational",
      "Microsoft-Windows-RemoteAccess/Operational",
      "Microsoft-Windows-Sysmon/Operational",
      "Microsoft-Windows-PowerShell/Operational",
      "Microsoft-Windows-Windows Defender/Operational",
      "Microsoft-Windows-TaskScheduler/Operational",
      "Microsoft-Windows-WMI-Activity/Operational"
    ],
    "channel_source_types": {
      "Microsoft-Windows-DNS-Server/Audit": "dns",
      "Microsoft-Windows-DHCP-Server/Operational": "dhcp",
      "Microsoft-Windows-RemoteAccess/Operational": "vpn"
    },
    "initial_lookback_hours": 24
  },
  "journald": {
    "enabled": true,
    "units": [],
    "initial_lookback_minutes": 60,
    "decode": true
  },
  "fim": {
    "enabled": true,
    "paths": ["/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin"],
    "interval_seconds": 300,
    "max_file_size_bytes": 10000000,
    "max_files_per_scan": 5000
  },
  "files": [
    {
      "path": "/var/log/nginx/access.log",
      "source_type": "web_server",
      "source_name": "nginx_access",
      "original_format": "plain",
      "start_at": "end",
      "decode": true
    }
  ]
}
```

- `agent_id`: ثابت لكل جهاز؛ هو مفتاح صحة المصادر. غيّره فقط إذا أردت جهازاً
  جديداً، ولا تجعل جهازين بنفس القيمة.
- `server_url`: بدون `/api/v1` — الوكيل يضيف المسار بنفسه. القيمة `"auto"`
  تجعل الوكيل يكتشف الخادم على الشبكة المحلية عند البدء وعند فشل الاتصال؛
  وإذا كانت فارغة أو غائبة يفشل التحميل ويطلب عنواناً صريحاً.
- `token`: اتركه فارغاً للانضمام التلقائي؛ يُخزَّن الرمز المشتق في
  `credentials.json` داخل `state_dir`. مرّره فقط للوضع المشترك القديم.
- `verify_tls`: اجعله `false` فقط لشهادة داخلية موقّعة ذاتياً. في الإنتاج استخدم
  شهادة موثوقة و`true`.
- `start_at`: `end` يبدأ من نهاية الملف عند أول تشغيل (الافتراضي الآمن)،
  و`beginning` يقرأ الملف كاملاً من البداية.
- `channel_source_types`: يربط قناة Windows بعائلة المصدر (`dns`/`dhcp`/`vpn`)
  بدلاً من `windows`؛ ثبّت الوكيل بـ`-EnableWindowsServiceChannels` لإضافتها.
- `decode`: عند `true` (الافتراضي) يفكّ الوكيل الصيغ الشائعة محلياً ويرسل JSON
  فيه حقول `user`/`source`/`event`/`file` جاهزة. السطر الأصلي محفوظ في
  `_sime.raw`، ويمكن إيقافه لكل مصدر أو لـ`journald` على حدة.
- `fim`: مراقبة سلامة الملفات. أول مسح كامل يُنشئ خط أساس صامتاً، وبعده
  تُرسل أحداث `file_added`/`file_modified`/`file_deleted` مع SHA-256.
  اضبط `paths` على أدلة محدودة؛ الوكيل لا يعبر روابط رمزية.
- لإضافة سجل تطبيق مخصص أضف عنصراً إلى `files` وأعد تشغيل الخدمة.
- الوكيل يكتشف واجهة الشبكة الفعلية (Wi-Fi/Ethernet/VPN) ويُرسل نوعها ونطاق
  CIDR والبوابة في النبضة، فتظهر في صفحة المصادر بجانب اسم الجهاز.

بعد تعديل الإعداد:
```bash
# Linux
sudo systemctl restart sime-agent
```
```powershell
# Windows
Restart-ScheduledTask -TaskName "SIME Agent"
```

### التوثيق مع المنصة

- **الافتراضي (بدون رمز على الجهاز):** الوكيل يرسل `agent_id` إلى
  `/ingest/agent/enroll` فيحصل على رمز مشتق خاص به ويخزّنه في
  `<state_dir>/credentials.json` (صلاحية `600`). كل الطلبات التالية تحمل
  `Authorization: Bearer <رمز-الجهاز>` و`X-SIME-Agent-Id: <agent_id>`.
- **الوضع المشترك (اختياري):** إذا مُرّر `--token` (أو `token` في الإعداد)
  يستخدمه الوكيل مباشرة، ويظل الخادم يقبل `SIME_AGENT_TOKEN` و
  `SIME_AGENT_PREVIOUS_TOKEN`.
- **تدوير المفتاح:** غيّر `SIME_AGENT_TOKEN` (أو `SIME_AGENT_ENROLLMENT_KEY`)
  وأعد تشغيل الخادم؛ سيرفض الوكلاء بـ401 ثم يعيدون الانضمام تلقائياً ويحصلون
  على الرمز الجديد دون لمس أي جهاز.

---

## 5) كيف يعمل (باختصار تقني)

1. **Heartbeat** كل 60 ثانية إلى `/api/v1/ingest/agent/heartbeat`:
   يسجّل المُجمِّع ومصادره، فتظهر في صحة المصادر بلا إعداد يدوي.
2. **Collect**: يقرأ دفعة من كل مصدر.
   - Windows: `EventRecordID` لكل قناة.
   - الملفات: `offset` + `inode` (يكتشف الدوران/القص).
   - journald: cursor.
3. **Batch**: يرسل دفعة مصدر واحد إلى `/api/v1/ingest/agent/batch`.
4. **Ack**: لا يتقدّم نقطة التفتيش إلا بعد `raw_written == عدد الأسطر` و
   `failed == 0`. عند انقطاع الشبكة أو رد غير مكتمل يعيد المحاولة، فقد يصل
   السطر مكرراً في أسوأ حالة — ولا يُفقد سطر.

المسارات على الخادم:
```
POST /api/v1/ingest/agent/enroll      # بلا رمز: يمنح رمزاً خاصاً بالجهاز
POST /api/v1/ingest/agent/heartbeat
POST /api/v1/ingest/agent/batch
```
`enroll` محمي بمفتاح الخادم وقيد الشبكة الخاصة (`SIME_AGENT_ENROLLMENT_LAN_ONLY`).
المسارات الأخرى ترفض بـ401 عند رمز غير صالح، وبـ503 إذا لم يُضبط مفتاح
الانضمام/الرمز أو كان الاستقبال معطّلاً.

---

## 6) استكشاف الأخطاء

| العَرَض | السبب المرجّح | الحل |
|---|---|---|
| `401 رمز وكيل SIME غير صالح` | مفتاح الخادم تغيّر، أو `token` يدوي خاطئ | أعد تشغيل الوكيل ليعيد الانضمام تلقائياً، أو صحّح `token` |
| `503 لم يُضبط مفتاح وكلاء SIME` | `SIME_AGENT_TOKEN` و`SIME_AGENT_ENROLLMENT_KEY` فارغان | أضف أحدهما إلى `.env` وأعد تشغيل المنصة |
| `403 الانضمام التلقائي مسموح من الشبكة الخاصة فقط` | الوكيل يصل من عنوان عام/موجَّه | اسمح بالشبكة الخاصة أو مرّر `--token` صراحةً |
| `cannot reach platform` | منفذ/جدار ناري/عنوان خاطئ | اختبر `curl http://SERVER:8081/healthz` من جهاز الوكيل |
| `auto-discovery ... found no SIME platform` | الخادم على شبكة أخرى، أو UDP/ICMP محجوب، أو 8081 مغلق | اسمح بـTCP 8081 من شبكة الوكيل أو مرّر `--server http://<ip>:8081` صراحةً |
| القناة Security لا تُقرأ | الوكيل لا يعمل كمسؤول | على Windows يجب أن تعمل المهمة كـ`SYSTEM` — أعد التثبيت كمسؤول |
| `journald unavailable` | لا يوجد systemd/journalctl | هذا طبيعي في الحاويات؛ عطّل `journald` |
| `log file not found` | المسار غير موجود على التوزيعة | عدّل `files` إلى المسار الفعلي |
| لا تظهر أحداث | الوكيل يقرأ من نهاية الملف فقط | استخدم `start_at: "beginning"` أو أرسل حدثاً جديداً |
| `state file unreadable` | ملف حالة تالف | أُعيد تسميته إلى `.corrupt`؛ الوكيل يكمل من جديد |

فحص شامل:
```bash
python -m sime_agent doctor --config /etc/sime-agent/agent.json
```

---

## 7) إلغاء التثبيت

Linux:
```bash
sudo bash install/uninstall-linux.sh          # يطلب تأكيداً ثم يوقف الخدمة
sudo bash install/uninstall-linux.sh --purge  # يحذف كل شيء
sudo bash install/uninstall-linux.sh --yes --purge  # بلا تأكيد (للأتمتة)
```

Windows (PowerShell كمسؤول):
```powershell
powershell -ExecutionPolicy Bypass -File .\install\uninstall-windows.ps1
powershell -ExecutionPolicy Bypass -File .\install\uninstall-windows.ps1 -Purge
powershell -ExecutionPolicy Bypass -File .\install\uninstall-windows.ps1 -Yes -Purge
```

---

## 8) تشغيل يدوي بدون تثبيت (للاختبار)

```bash
cd agent
python -m sime_agent discover
python -m sime_agent discover --json
python -m sime_agent status --config ./my-agent.json
python -m sime_agent ui --config ./my-agent.json --allow-control
python -m sime_agent print-config --config agent.example.json
python -m sime_agent test --config ./my-agent.json
python -m sime_agent run --config ./my-agent.json --once
```

## 9) اختبارات الوكيل

```bash
python -m unittest discover -s agent/tests -v
```
