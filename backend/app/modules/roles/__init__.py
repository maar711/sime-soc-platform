"""وحدة الأدوار والصلاحيات — قراءة النموذج وتحرير الأدوار المخصّصة.

    from app.modules.roles.router import router

⚠️ الأدوار النظامية (`is_system = true`) **لا تُحرَّر من الـ API**: مصدرها
`constants.py` وملفات السياسة مُولَّدة منه. راجع `service.py` للسبب الكامل —
وأهمّه أن الزرع يمحو أي تعديل عند أول إعادة نشر.
"""

from app.modules.roles.router import router

__all__ = ["router"]
