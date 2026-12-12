"""عملاء الخدمات الخارجية: Redis و Elasticsearch.

كائنات وحيدة تُنشأ عند الإقلاع وتُغلق عند الإطفاء. لا يُنشئ أي مسار API
عميلاً بنفسه — يستخدم `get_redis()` / `get_elasticsearch()` دائماً.
"""

from __future__ import annotations

from elasticsearch import AsyncElasticsearch
from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

_redis: Redis | None = None
_elasticsearch: AsyncElasticsearch | None = None


# ═══════════════════════════════════════════════════════════════════
# Redis — طابور، تخزين مؤقت، نبضات، نافذة إزالة التكرار
# ═══════════════════════════════════════════════════════════════════
async def init_redis() -> Redis:
    """يُنشئ عميل Redis. لا يتصل فعلياً — الاتصال يحدث عند أول أمر."""
    global _redis
    if _redis is None:
        settings = get_settings()
        _redis = Redis.from_url(
            settings.redis.dsn,
            socket_timeout=settings.redis.socket_timeout,
            socket_connect_timeout=settings.redis.socket_timeout,
            decode_responses=True,
        )
        logger.debug("redis_client_created", host=settings.redis.host)
    return _redis


def get_redis() -> Redis:
    """يُعيد عميل Redis. يرمي استثناءً إن لم يُهيَّأ بعد — خطأ برمجي لا تشغيلي."""
    if _redis is None:
        raise RuntimeError("عميل Redis غير مُهيَّأ — نادِ init_redis() عند الإقلاع")
    return _redis


# ═══════════════════════════════════════════════════════════════════
# Elasticsearch — السجل الخام + الأحداث الموحّدة + التنبيهات
# ═══════════════════════════════════════════════════════════════════
async def init_elasticsearch() -> AsyncElasticsearch | None:
    """يُنشئ عميل Elasticsearch. يُعيد None إن لم تُضبَط عناوين الاتصال."""
    global _elasticsearch
    settings = get_settings()

    if not settings.elasticsearch.is_configured:
        logger.warning("elasticsearch_not_configured", reason="لا توجد عناوين في ELASTICSEARCH_HOSTS")
        return None

    if _elasticsearch is None:
        _elasticsearch = AsyncElasticsearch(
            hosts=settings.elasticsearch.host_list,
            basic_auth=settings.elasticsearch.basic_auth,
            verify_certs=settings.elasticsearch.verify_certs,
            request_timeout=settings.elasticsearch.request_timeout,
            max_retries=settings.elasticsearch.max_retries,
            retry_on_timeout=True,
        )
        logger.debug("elasticsearch_client_created", hosts=settings.elasticsearch.host_list)
    return _elasticsearch


def get_elasticsearch() -> AsyncElasticsearch | None:
    """يُعيد عميل Elasticsearch أو None إن لم يكن مُضبَطاً.

    إرجاع None مقصود: غياب Elasticsearch لا يجب أن يُسقط التطبيق — يجعل
    تقرير السلامة يقول `not_configured` بصراحة بدل أن يرمي استثناءً.
    """
    return _elasticsearch


async def close_clients() -> None:
    """يُغلق كل العملاء — يُنادى من lifespan عند الإطفاء."""
    global _redis, _elasticsearch

    if _redis is not None:
        await _redis.aclose()
        logger.debug("redis_client_closed")
        _redis = None

    if _elasticsearch is not None:
        await _elasticsearch.close()
        logger.debug("elasticsearch_client_closed")
        _elasticsearch = None
