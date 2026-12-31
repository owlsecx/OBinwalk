from __future__ import annotations

import math
from collections import Counter
from typing import Dict

class SafeCounter:
    __slots__ = ("freq", "total_bytes")

    def __init__(self):
        self.freq        = [0] * 256
        self.total_bytes = 0

    def update(self, chunk: bytes):
        for b, c in Counter(chunk).items():
            self.freq[b] += c
        self.total_bytes += len(chunk)

    def entropy(self) -> float:
        if not self.total_bytes:
            return 0.0
        tb  = self.total_bytes
        ent = 0.0
        for c in self.freq:
            if c > 0:
                p    = c / tb
                ent -= p * math.log2(p)
        return ent

    def byte_distribution(self) -> Dict[int, float]:
        if not self.total_bytes:
            return {}
        return {i: self.freq[i]/self.total_bytes for i in range(256) if self.freq[i]}


def shannon_entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    freq  = Counter(data)
    total = len(data)
    return -sum((c/total) * math.log2(c/total) for c in freq.values() if c > 0)
