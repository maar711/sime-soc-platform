"""وحدة إدارة المستخدمين — إنشاء الحسابات وحالتها وأدوارها.

    from app.modules.users.router import router

كل نقاط النهاية خلف `users:admin`. وحرّاس «لا تعطّل نفسك» و«لا تسحب آخر
مسؤول» في `service.py` — راجع رأسها، فهما يمنعان منصةً بلا مسؤول.
"""

from app.modules.users.router import router

__all__ = ["router"]
