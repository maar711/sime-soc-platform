"""Rebuild the asset inventory so the topology matches real events.

Run from the repository root:

    python scripts/reconcile_assets.py

What it does, in order:
  1. Revive assets still referenced by an enabled log source.
  2. Link log sources to their collectors when the link is missing.
  3. Create missing IP/hostname identifiers for every active asset.
  4. Merge assets that claim the same concrete identity (IP/hostname).
  5. Reconcile again after the merge.
  6. Backfill asset links onto already-stored events and alerts.
  7. Derive each source's last-event time from those events.

The merge step is conservative: it only groups assets that share a concrete
IP or hostname claim, never name similarity. Use ``--no-merge`` to inspect the
inventory first.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.db.session import dispose_engine, get_session_factory
from app.modules.assets.reconcile import (
    backfill_event_asset_links,
    merge_duplicate_assets,
    reconcile_asset_identifiers,
)
from app.modules.sources.ingestion_health import backfill_source_health


async def run(merge: bool) -> None:
    async with get_session_factory()() as session:
        first = await reconcile_asset_identifiers(session)
        print("reconcile:", first.as_dict())
        if merge:
            merged = await merge_duplicate_assets(session)
            print("merge:", merged.as_dict())
            second = await reconcile_asset_identifiers(session)
            print("reconcile-after-merge:", second.as_dict())
        links = await backfill_event_asset_links(session)
        print("event-link-backfill:", links)
        health = await backfill_source_health(session)
        print("source-health-backfill:", health)
    await dispose_engine()


def main() -> None:
    parser = argparse.ArgumentParser(description="Reconcile assets, identifiers, and event links.")
    parser.add_argument(
        "--no-merge",
        action="store_true",
        help="Do not merge duplicate assets; only rebuild identifiers and links.",
    )
    args = parser.parse_args()
    asyncio.run(run(merge=not args.no_merge))


if __name__ == "__main__":
    main()
