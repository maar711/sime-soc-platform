"""Reset a platform user's password and unlock the account.

Run from the repository root (the backend virtualenv must exist):

    backend\\.venv\\Scripts\\python.exe scripts\\reset_password.py --username admin

The password is prompted without echo. Pass `--password` only in automation.
This is a local recovery tool; it never prints the password or its hash.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from sqlalchemy import select  # noqa: E402

from app.core.security import hash_password, password_policy_violations  # noqa: E402
from app.db.models.identity import User  # noqa: E402
from app.db.session import dispose_engine, get_session_factory  # noqa: E402


async def reset_password(username: str, password: str, *, activate: bool) -> int:
    violations = password_policy_violations(password, username=username)
    if violations:
        print("كلمة المرور لا تحقق السياسة:")
        for violation in violations:
            print(" -", violation)
        return 2

    async with get_session_factory()() as session:
        user = await session.scalar(
            select(User).where(User.username == username, User.deleted_at.is_(None))
        )
        if user is None:
            print(f"لا يوجد مستخدم نشط بهذا الاسم: {username}")
            return 1

        user.password_hash = hash_password(password)
        user.is_locked = False
        user.failed_attempts = 0
        user.locked_until = None
        user.password_changed_at = datetime.now(UTC)
        if activate:
            user.is_active = True
        await session.commit()

        print(
            f"تم تحديث كلمة المرور: {user.username} | "
            f"active={user.is_active} locked={user.is_locked}"
        )
    await dispose_engine()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Reset a SOC platform user's password.")
    parser.add_argument("--username", required=True, help="اسم المستخدم")
    parser.add_argument(
        "--password",
        default=None,
        help="كلمة المرور الجديدة (اتركها فارغة ليُطلب إدخالها دون إظهار)",
    )
    parser.add_argument(
        "--no-activate",
        action="store_true",
        help="لا تفعّل الحساب إن كان معطّلاً",
    )
    args = parser.parse_args()

    password = args.password
    if not password:
        password = getpass.getpass("كلمة المرور الجديدة: ")
        confirm = getpass.getpass("تأكيد كلمة المرور: ")
        if password != confirm:
            print("كلمتا المرور غير متطابقتين.")
            return 2

    return asyncio.run(
        reset_password(
            args.username.strip(),
            password,
            activate=not args.no_activate,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
