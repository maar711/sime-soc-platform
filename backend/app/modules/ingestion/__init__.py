"""وحدة التجميع — نقطة دخول السجلات الخام وخط المعالجة.

البنية:
- router.py (prefix /ingest): استقبال السجلات الخام الحقيقية — /raw, /raw/batch, /pipeline/run
- service.py: محرك التوحيد والتحقق والفهرسة
- repository.py: الوصول إلى Elasticsearch (soc-raw-*, soc-events-*, soc-quarantine-*)
- generator.py: أدوات توليد سجلات اختبارية صريحة (test data) — لا تدخل اللوحة الحية

هامة: بيانات التوليد الاصطناعي تُعلَّم بوضوح أنها test data — لا تُمرَّر
أبداً في مسار الاستقبال الحقيقي /ingest/raw حتى لا تختلط بالأحداث الواردة
ويخطئ المحلل في قراءة اللوحة.
"""

from app.modules.ingestion.router import router

__all__ = ["router"]
