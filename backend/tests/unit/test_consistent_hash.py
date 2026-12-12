"""اختبارات Consistent Hashing — التوزيع والاستقرار وإعادة التوزيع."""

from __future__ import annotations

from app.core.consistent_hash import ConsistentHashRing, shard_for


def test_ring_is_stable_for_the_same_key() -> None:
    ring = ConsistentHashRing(["cache-a", "cache-b", "cache-c"])
    first = ring.get_node("event:42")
    for _ in range(20):
        assert ring.get_node("event:42") == first


def test_ring_distributes_keys_across_nodes() -> None:
    ring = ConsistentHashRing(["cache-a", "cache-b", "cache-c"])
    nodes = {ring.get_node(f"key-{index}") for index in range(200)}
    assert nodes == {"cache-a", "cache-b", "cache-c"}


def test_add_remove_node_moves_only_a_fraction_of_keys() -> None:
    ring = ConsistentHashRing(["cache-a", "cache-b", "cache-c"])
    before = {f"key-{index}": ring.get_node(f"key-{index}") for index in range(500)}
    ring.add_node("cache-d")
    after = {f"key-{index}": ring.get_node(f"key-{index}") for index in range(500)}
    moved = sum(1 for key in before if before[key] != after[key])
    assert 0 < moved < len(before) * 0.5


def test_replication_factor_returns_distinct_nodes() -> None:
    ring = ConsistentHashRing(["a", "b", "c"])
    nodes = ring.get_nodes("critical-alert", 3)
    assert len(nodes) == 3
    assert len(set(nodes)) == 3


def test_shard_for_is_deterministic() -> None:
    assert shard_for("tenant-1:event-9", 8) == shard_for("tenant-1:event-9", 8)
    assert 0 <= shard_for("tenant-1:event-9", 8) < 8
