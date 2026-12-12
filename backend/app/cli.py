"""أوامر تشغيل المنصة من طرفية الخادم.

━━━ لماذا CLI وهذا مشروع واجهة برمجية؟ ━━━

لأن **منصةً بلا حساب لا يستطيع أحد الدخول إليها**. الصلاحيات والأدوار
تُزرع آلياً عند الإقلاع، لكن لا يوجد مسؤول يملك `users:admin` ليُنشئ أول
مسؤول — فالحلقة مغلقة بالبناء. وفتحها بمسار مكشوف في الـ API («إنشاء أول
مسؤول إن كانت القاعدة فارغة») كان يجعل أخطر عملية في المنصة متاحةً **قبل**
أن يوجد أي حساب يحرسها.

فالعملية التي تحتاج أن تسبق وجود المسؤول تعمل حيث لا يعمل الـ API: على
الخادم، بوصول مباشر إلى قاعدة البيانات، بيد من يشغّل المنصة.

━━━ وليست بديلاً عن الـ API ━━━

أمران لا ثالث: إنشاء أول حساب، وتوليد ملفات السياسة. ولا أمر لإدارة
المستخدمين هنا — تعديل حساب قائم أو تعطيله أو تغيير أدواره كلها في
`/api/v1/users`، لأنها عمليات **تُدقَّق بفاعل بشري** ويجب أن تخضع لـ RBAC.
وما في هذا الملف لا يخضع لـ RBAC بحكم أنه يعمل خارج التطبيق أصلاً — وهذا
سببه مذكور أعلاه، لا مُغفَل.

━━━ ⚠️ كلمة السر لا تُمرَّر علماً (flag) أبداً ━━━

لا `--password`. السبب أن معاملات سطر الأوامر تُسجَّل في `history` وفي
قائمة عمليات النظام (`ps`) وفي سجلات التشغيل الآلي — أي أن كلمة السر
تُكتب في ثلاثة مواضع دائمة قبل أن تصل إلى التجزئة. تُقرأ بـ`getpass`
(بلا صدى)، أو تُولَّد بـ`--generate`.

وتفصيل أخير: التطبيق يحتاج قاعدة بيانات — والمحرّك يُنشأ عند أول استخدام
لا عند الاستيراد، فاستيراد هذا الملف لا يفتح اتصالاً. ولذلك `export-policies`
يعمل بلا قاعدة بيانات إطلاقاً، وهذا مقصود: توليد السياسة عملية بناء.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.core.exceptions import AppError, NotFoundError
from app.db.policy_export import differing_paths, write_policy_files
from app.db.session import dispose_engine, get_session_factory
from app.modules.users.schemas import UserCreatedResponse
from app.modules.users.service import bootstrap_user

_EXIT_OK = 0
_EXIT_FAILURE = 1
_EXIT_USAGE = 2

_DEFAULT_ROLE = "SuperAdmin"


class CliError(Exception):
    """خطأ يُعرض للمستخدم كسطر مفهوم — لا تتبّع.

    ⚠️ مرفوعة **هنا فقط**، ولا تُستخدم للتحكّم في مسار داخل التطبيق. غرضها
    أن تفصل «المستخدم أخطأ في الاستخدام» عن «هناك عطل»: الأولى تُطبع
    برسالة، والثانية يجب أن تُسقِط الأمر بتتبّع كامل لأن التتبّع هو
    المعلومة المفيدة فيه.
    """


# ═══════════════════════════════════════════════════════════════════
# إنشاء حساب
# ═══════════════════════════════════════════════════════════════════
def _prompt_password() -> str:
    """يقرأ كلمة السر من الطرفية بلا صدى — مرتين.

    ━━━ ولماذا مرتين؟ ━━━
    لأن `getpass` **لا يُظهر ما كُتب**، فخطأ مطبعي في كلمة سر لا يُرى ولا
    يُصحَّح: يُنشأ الحساب بكلمة لا يعرفها أحد، ولا سبيل لاسترجاعها (النظام
    لا يخزّن نصّاً). والتأكيد هو الفحص الوحيد المتاح قبل الكتابة.

    ⚠️ والفحص هنا على **التطابق** لا على السياسة: السياسة تُفحص في الخدمة
    حيث تعيش قواعدها، وفحصها في موضعين يعني موضعين يتباعدان. ولذلك تُقرأ
    كلمتا السر ثم تُمرَّر واحدة — والتأكيد لا يخرج من هذه الدالة.
    """
    if not sys.stdin.isatty():
        # بلا طرفية تفشل `getpass` بالانزلاق إلى القراءة من المدخل القياسي
        # بصدى، أي أن كلمة السر تُطبع في سجل التشغيل الآلي. والفشل الصريح
        # أفضل من سلوك يُخالف الغرض منه بصمت.
        raise CliError(
            "لا طرفية تفاعلية لقراءة كلمة السر. استخدم --generate لتوليدها، "
            "أو شغّل الأمر يدوياً على الخادم."
        )

    first = getpass.getpass("كلمة السر: ")
    second = getpass.getpass("تأكيد كلمة السر: ")
    if first != second:
        raise CliError("كلمتا السر غير متطابقتين.")
    if not first:
        raise CliError("كلمة سر فارغة.")
    return first


def _explain(exc: AppError) -> str:
    """يحوّل استثناء مجال إلى رسالة متعدّدة الأسطر — بأسباب التحقّق مفصَّلة.

    `PasswordPolicyError` تحمل قائمة مخالفات في `errors`؛ وطباعتها كسطر
    واحد يترك المستخدم يخمّن أي شرط أخفق. والقائمة موجودة أصلاً لهذا
    الغرض — إسقاطها هنا يُلغي سبب وجودها.
    """
    lines = [exc.detail or exc.title]
    raw = exc.extra.get("errors")
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("message"):
                lines.append(f"  • {item['message']}")
    return "\n".join(lines)


def _explain_creation_error(exc: AppError) -> str:
    """`_explain` مع تلميح عند دور مجهول.

    ⚠️ الدمج **هنا** لا في `_cmd_create_user`: ذاك يلتقط `AppError` قبل أن
    يخرج من `_create_user_async`، فمعالج خارجي كان لا يُنادى أبداً — وهو
    عطل لا يظهر في أي اختبار سلوكي (النصّ يظلّ صحيحاً، والتلميح فقط لا
    يظهر). موضع التحويل والموضع الذي يعرف السياق يجب أن يكونا واحداً.
    """
    message = _explain(exc)
    if isinstance(exc, NotFoundError):
        # الدور المجهول في تثبيت جديد سببه غالباً أن البذر لم يعمل، لا أن
        # الاسم مكتوب خطأً — والرسالة وحدها تُرسل المستخدم للبحث عن خطأ
        # مطبعي غير موجود.
        message += (
            "\n\nإن كانت قاعدة البيانات جديدة، فالأدوار تُزرع عند أول إقلاع\n"
            "للتطبيق: شغّل خدمة الـ API مرة واحدة ثم أعد هذا الأمر."
        )
    return message


async def _create_user_async(args: argparse.Namespace) -> int:
    password = None if args.generate else _prompt_password()
    role_names: list[str] = args.role or [_DEFAULT_ROLE]

    session_factory = get_session_factory()
    try:
        async with session_factory() as session:
            try:
                created = await bootstrap_user(
                    session,
                    username=args.username,
                    email=args.email,
                    full_name=args.full_name,
                    password=password,
                    role_names=role_names,
                )
            except AppError as exc:
                # تراجع صريح: الخدمة تُودع بنفسها عند النجاح فقط، فالفشل
                # يترك معاملة مفتوحة. إغلاق الجلسة يتراجع عنها ضمنياً، لكن
                # الاعتماد على ذلك يجعل صحّة التراجع ضمنية في موضع لا يقرؤه
                # من يراجع الخدمة.
                await session.rollback()
                raise CliError(_explain_creation_error(exc)) from exc
            except SQLAlchemyError as exc:
                await session.rollback()
                raise CliError(
                    f"تعذّر الوصول إلى قاعدة البيانات: {exc.__class__.__name__}\n"
                    f"  المضيف المضبوط: {get_settings().postgres.host}:"
                    f"{get_settings().postgres.port}"
                ) from exc
    finally:
        await dispose_engine()

    _report_created(created)
    return _EXIT_OK


def _report_created(created: UserCreatedResponse) -> None:
    print("أُنشئ الحساب:")
    print(f"  المُعرّف   : {created.id}")
    print(f"  اسم الدخول : {created.username}")
    print(f"  البريد     : {created.email}")
    print(f"  الأدوار    : {', '.join(created.roles) or '— بلا أدوار —'}")

    if created.initial_password:
        # ⚠️ المخرج القياسي يُظلّ في تمرير الطرفية (scrollback)، ويُكتب في
        # سجلّ التشغيل الآلي إن شُغّل الأمر هناك. لا سبيل لطباعة سرّ بلا
        # أثر — والبديل (عدم الطباعة) يجعل الحساب بلا كلمة سر معروفة.
        print()
        print("  ⚠️ كلمة السر المُولَّدة — تُعرض مرة واحدة ولا يمكن استرجاعها:")
        print(f"     {created.initial_password}")

    print()
    print("سُجّلت الواقعة في audit_log بفاعل SYSTEM و`user_id = NULL` —")
    print("لأن العملية جاءت من طرفية الخادم لا من مستخدم مسجَّل.")


def _cmd_create_user(args: argparse.Namespace) -> int:
    return asyncio.run(_create_user_async(args))


# ═══════════════════════════════════════════════════════════════════
# توليد ملفات السياسة
# ═══════════════════════════════════════════════════════════════════
def _cmd_export_policies(args: argparse.Namespace) -> int:
    """يولّد — أو يتحقّق من — ملفات `authentication/`.

    لا قاعدة بيانات ولا خدمة تعمل: المصدر `constants.py` والمصفوفة، وكلاهما
    في الذاكرة. وهذا ما يجعل الأمر صالحاً للتشغيل في خطّ التحقّق الآلي.
    """
    base_dir = get_settings().authentication_dir

    if args.check:
        differing = differing_paths(base_dir)
        if differing:
            print("ملفات السياسة لا تطابق الكود:", file=sys.stderr)
            for path in differing:
                print(f"  - {path}", file=sys.stderr)
            print(
                "\nأعد التوليد: python -m app.cli export-policies",
                file=sys.stderr,
            )
            return _EXIT_FAILURE
        print(f"ملفات السياسة مطابقة للكود ({base_dir}).")
        return _EXIT_OK

    written = write_policy_files(base_dir)
    for path in written:
        print(f"  كُتب: {path.relative_to(base_dir)}")
    print(f"\n{len(written)} ملفات في {base_dir}")
    return _EXIT_OK


# ═══════════════════════════════════════════════════════════════════
# نقطة الدخول
# ═══════════════════════════════════════════════════════════════════
def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="أوامر تشغيل منصة SOC من طرفية الخادم — بلا مسار مقابل في الـ API.",
    )
    subcommands = parser.add_subparsers(dest="command", metavar="<الأمر>")

    create = subcommands.add_parser(
        "create-user",
        help="ينشئ حساباً — بما فيه أول مسؤول في منصة فارغة",
        description=(
            "ينشئ حساباً بكلمة سر من الطرفية أو مُولَّدة. "
            "لا يقبل كلمة السر علماً لأن سطر الأوامر يُسجَّل في history وps."
        ),
    )
    create.add_argument("--username", required=True, metavar="NAME",
                        help="اسم الدخول (3-64 حرفاً: أحرف وأرقام و . _ -)")
    create.add_argument("--email", required=True, metavar="ADDR", help="البريد الإلكتروني")
    create.add_argument("--full-name", default=None, metavar="TEXT", help="الاسم الكامل")
    create.add_argument(
        "--role", action="append", default=None, metavar="ROLE",
        help=f"اسم دور — يُكرَّر لعدة أدوار (الافتراضي: {_DEFAULT_ROLE})",
    )
    create.add_argument(
        "--generate", action="store_true",
        help="يولّد كلمة سر قوية ويطبعها مرة واحدة بدل طلبها من الطرفية",
    )
    create.set_defaults(handler=_cmd_create_user)

    export = subcommands.add_parser(
        "export-policies",
        help="يعيد توليد ملفات السياسة في authentication/",
        description=(
            "يكتب policies/{roles,permissions,data_scopes}.yml و config/token.yml "
            "من constants.py ومصفوفة الأدوار. لا يحتاج قاعدة بيانات."
        ),
    )
    export.add_argument(
        "--check", action="store_true",
        help="يتحقّق من المطابقة ولا يكتب — رمز الخروج 1 عند أي اختلاف",
    )
    export.set_defaults(handler=_cmd_export_policies)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return _EXIT_USAGE

    try:
        return int(handler(args))
    except CliError as exc:
        print(f"خطأ: {exc}", file=sys.stderr)
        return _EXIT_FAILURE


if __name__ == "__main__":
    sys.exit(main())
