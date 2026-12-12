import uuid
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

from app.core.dependencies import Principal
from app.core.exceptions import PermissionDeniedError
from app.modules.users.repository import permission_codes_by_role_ids
from app.modules.users.service import _assert_assignable_roles


class TestRolePermissionLookup(IsolatedAsyncioTestCase):
    async def test_groups_permission_codes_by_role(self) -> None:
        role_id = uuid.uuid4()
        other_role_id = uuid.uuid4()
        result = SimpleNamespace(
            tuples=lambda: SimpleNamespace(
                all=lambda: [
                    (role_id, "events:read"),
                    (role_id, "events:write"),
                    (other_role_id, "alerts:read"),
                ]
            )
        )
        session = SimpleNamespace(execute=AsyncMock(return_value=result))

        permissions = await permission_codes_by_role_ids(
            session, [role_id, other_role_id]
        )

        self.assertEqual(
            permissions,
            {
                role_id: {"events:read", "events:write"},
                other_role_id: {"alerts:read"},
            },
        )


class TestAssignableRolePermissions(IsolatedAsyncioTestCase):
    async def test_rejects_granting_a_permission_the_actor_does_not_hold(self) -> None:
        role_id = uuid.uuid4()
        actor = Principal(
            user_id=uuid.uuid4(),
            username="operator",
            email=None,
            full_name=None,
            roles=("UserAdmin",),
            permissions=frozenset({"users:admin"}),
            severity_max=None,
            data_scope_group_ids=None,
        )

        with (
            patch(
                "app.modules.users.repository.permission_codes_by_role_ids",
                AsyncMock(return_value={role_id: {"events:read", "users:admin"}}),
            ),
            self.assertRaises(PermissionDeniedError),
        ):
            await _assert_assignable_roles(object(), actor, [SimpleNamespace(id=role_id)])

    async def test_allows_grants_within_the_actors_permission_set(self) -> None:
        role_id = uuid.uuid4()
        actor = Principal(
            user_id=uuid.uuid4(),
            username="operator",
            email=None,
            full_name=None,
            roles=("UserAdmin",),
            permissions=frozenset({"users:admin", "events:read"}),
            severity_max=None,
            data_scope_group_ids=None,
        )

        with patch(
            "app.modules.users.repository.permission_codes_by_role_ids",
            AsyncMock(return_value={role_id: {"events:read"}}),
        ):
            await _assert_assignable_roles(
                object(), actor, [SimpleNamespace(id=role_id)]
            )
