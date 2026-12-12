"""Add DNS/DHCP/VPN to log source and DLQ source-type checks.

Revision ID: 0010_source_types_dns_dhcp_vpn
Revises: 0009_handoff_attempt_tracking
Create Date: 2026-12-04

The project contract defines eight source families: Windows, Linux, network
devices, firewall, web server, application, database, and DNS/DHCP/VPN. DNS,
DHCP, and VPN were previously folded into network_device/firewall; this
migration makes them first-class values so the database accepts them.
"""
from collections.abc import Sequence

from alembic import op

revision: str = "0010_source_types_dns_dhcp_vpn"
down_revision: str | Sequence[str] | None = "0009_handoff_attempt_tracking"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW_TYPES = (
    "windows",
    "linux",
    "network_device",
    "firewall",
    "web_server",
    "application",
    "database",
    "dns",
    "dhcp",
    "vpn",
    "unknown",
)
_OLD_TYPES = (
    "windows",
    "linux",
    "network_device",
    "firewall",
    "web_server",
    "application",
    "database",
    "unknown",
)


def _check_sql(column: str, values: tuple[str, ...]) -> str:
    return "(" + column + ")::text = ANY (ARRAY[" + ", ".join(
        "'" + value + "'::character varying" for value in values
    ) + "]::text[])"


def _replace(column: str, values: tuple[str, ...]) -> None:
    for table in ("log_sources", "dlq_records"):
        constraint = f"ck_{table}_source_type"
        op.execute(f'ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {constraint}')
        op.execute(
            f"ALTER TABLE {table} ADD CONSTRAINT {constraint} "
            f"CHECK ({_check_sql(column, values)})"
        )


def upgrade() -> None:
    _replace("source_type", _NEW_TYPES)


def downgrade() -> None:
    _replace("source_type", _OLD_TYPES)
