"""وحدة سجل التدقيق العامة — قراءة فقط.

    from app.modules.audit.router import router

⚠️ **لا يُستورد من هذه الوحدة أي شيء يكتب في `audit_log` أو`login_audit`.**
الكتابة من `app.core.audit` وحدها، داخل معاملة العملية التي تصفها الواقعة.
وهذا الفصل هو ما يجعل السجل صالحاً كدليل: لكل صفّ عمليةٌ حقيقية تقف خلفه.
"""

from app.modules.audit.router import router

__all__ = ["router"]
