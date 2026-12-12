"""Consistent hashing ring — توزيع مفاتيح مستقر عبر العُقد.

يُستخدم لتوزيع مفاتيح الكاش/التقسيم على عُقد افتراضية بحيث تؤدي إضافة
عقدة أو إزالتها إلى نقل جزء صغير فقط من المفاتيح. التطبيق الحالي يستخدم
عقدة Redis واحدة، لكن الحلقة جاهزة للتوسع الأفقي دون تغيير واجهة الكود.
"""

from __future__ import annotations

import bisect
import hashlib
from collections.abc import Iterable


def _digest(value: str) -> int:
    return int.from_bytes(hashlib.blake2b(value.encode("utf-8"), digest_size=8).digest(), "big")


class ConsistentHashRing:
    """حلقة تجزئة متسقة مع عُقد افتراضية (virtual nodes)."""

    def __init__(self, nodes: Iterable[str] = (), replicas: int = 128) -> None:
        if replicas < 1:
            raise ValueError("replicas must be >= 1")
        self.replicas = replicas
        self._ring: dict[int, str] = {}
        self._sorted: list[int] = []
        self._nodes: set[str] = set()
        for node in nodes:
            self.add_node(node)

    @property
    def nodes(self) -> set[str]:
        return set(self._nodes)

    def add_node(self, node: str) -> None:
        if not node or node in self._nodes:
            return
        self._nodes.add(node)
        for index in range(self.replicas):
            point = _digest(f"{node}#{index}")
            self._ring[point] = node
        self._sorted = sorted(self._ring)

    def remove_node(self, node: str) -> None:
        if node not in self._nodes:
            return
        self._nodes.remove(node)
        for index in range(self.replicas):
            self._ring.pop(_digest(f"{node}#{index}"), None)
        self._sorted = sorted(self._ring)

    def get_node(self, key: str) -> str | None:
        if not self._sorted:
            return None
        point = _digest(key)
        index = bisect.bisect_left(self._sorted, point)
        if index == len(self._sorted):
            index = 0
        return self._ring[self._sorted[index]]

    def get_nodes(self, key: str, count: int) -> list[str]:
        """يعيد عقداً متتابعة على الحلقة (replication factor)."""
        if not self._sorted or count <= 0:
            return []
        point = _digest(key)
        index = bisect.bisect_left(self._sorted, point)
        result: list[str] = []
        seen: set[str] = set()
        for offset in range(len(self._sorted)):
            node = self._ring[self._sorted[(index + offset) % len(self._sorted)]]
            if node in seen:
                continue
            seen.add(node)
            result.append(node)
            if len(result) >= count:
                break
        return result


def shard_for(key: str, shards: int) -> int:
    """يعيد رقم shard ثابتاً لمفتاح ضمن عدد shards محدد."""
    if shards < 1:
        raise ValueError("shards must be >= 1")
    ring = ConsistentHashRing([f"shard-{index}" for index in range(shards)])
    node = ring.get_node(key)
    return int(node.rsplit("-", 1)[1]) if node else 0
