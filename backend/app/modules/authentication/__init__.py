"""وحدة المصادقة — الدخول والجلسات والصلاحيات وتدقيق الدخول.

الواجهة العامة للوحدة:

    from app.modules.authentication.router import router

ولا يُستورد من `service` أو `repository` خارج الوحدة: وحدات أخرى تحتاج
«من هو الفاعل» تستخدم `app.core.dependencies` — فالصلاحيات ليست ملك هذه
الوحدة بل ملك النواة، وهذه الوحدة تُصادق فقط.

⚠️ **`schemas.py` استثناء مقصود**: يمكن استيراد نماذجه من `users` و`roles`
بلا حرج، لأن العقد العام لـ`/auth/me` (من أنا وبماذا أملك) يقرأه المستهلك
الآلي للمشروعين 2 و3 من هذا الملف مباشرةً.
"""

from app.modules.authentication.router import router

__all__ = ["router"]
