"""التسجيل المنظّم (Structured Logging).

كل سطر سجل يُخرَج إما JSON (للإنتاج — قابل للفهرسة في Elasticsearch) أو
نصّاً ملوّناً مقروءاً (للتطوير). الفرق في العارض (Renderer) فقط — نفس
الحقول في الحالتين، فلا تختلف بنية السجل بين البيئتين.

كل سجل يخصّ طلباً يحمل `request_id` تلقائياً عبر contextvars — وهذا ما
يجعل تتبّع طلب واحد عبر كل طبقات المعالجة ممكناً.
"""

from __future__ import annotations

import logging
import sys
from typing import Any

import structlog
from structlog.types import EventDict, Processor

from app.core.config import Settings

# مكتبات ثرثرة — تُخفَّض في الإنتاج لتقليل الضجيج
_NOISY_LOGGERS = (
    "elastic_transport.transport",
    "elasticsearch",
    "httpx",
    "httpcore",
    "asyncio",
)


def _drop_color_message(_logger: Any, _name: str, event_dict: EventDict) -> EventDict:
    """يحذف مفتاح `color_message` الذي تضيفه uvicorn — مكرّر مع `event`."""
    event_dict.pop("color_message", None)
    return event_dict


def configure_logging(settings: Settings) -> None:
    """يُهيّئ structlog ومكتبة logging القياسية معاً — يُنادى مرة واحدة عند الإقلاع.

    السبب في توحيدهما: مكتبات الطرف الثالث (uvicorn, sqlalchemy, elasticsearch)
    تُسجّل عبر `logging` القياسي، ولا نريد سجلين بتنسيقين مختلفين في نفس الملف.
    """
    level = getattr(logging, settings.app.log_level)
    use_json = settings.app.log_format == "json"

    shared_processors: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
        _drop_color_message,
    ]

    renderer: Processor = (
        structlog.processors.JSONRenderer(sort_keys=True)
        if use_json
        else structlog.dev.ConsoleRenderer(colors=sys.stdout.isatty())
    )

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            renderer,
        ],
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    for existing in root_logger.handlers[:]:
        root_logger.removeHandler(existing)
    root_logger.addHandler(handler)
    root_logger.setLevel(level)

    # uvicorn يضيف مُعالِجاته الخاصة — نُلغيها ليمرّ عبر مُعالِجنا الموحّد
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "gunicorn"):
        logger = logging.getLogger(name)
        for existing in logger.handlers[:]:
            logger.removeHandler(existing)
        logger.propagate = True

    # في الإنتاج نخفض ضجيج المكتبات — في التطوير نُبقيه للتشخيص
    if settings.app.is_production:
        for name in _NOISY_LOGGERS:
            logging.getLogger(name).setLevel(logging.WARNING)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """يُعيد مسجّلاً منظّماً. الاستخدام المعتاد في أعلى كل ملف:

        from app.core.logging import get_logger
        logger = get_logger(__name__)
    """
    return structlog.get_logger(name)


def bind_request_context(**values: Any) -> None:
    """يربط قيماً بكل السجلات الصادرة من الطلب الحالي (request_id, user, path).

    لا يحتاج تمريراً يدوياً — contextvars تتكفّل بالعزل بين الطلبات المتزامنة.
    """
    structlog.contextvars.bind_contextvars(**values)


def clear_request_context() -> None:
    """يُنظّف سياق الطلب. إلزامي في نهاية كل طلب لمنع تسرّب السياق بين الطلبات."""
    structlog.contextvars.clear_contextvars()
