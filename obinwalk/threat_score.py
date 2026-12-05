from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict

from .terminal_colors import C

@dataclass
class ThreatScore:
    total:      int = 0
    breakdown:  Dict[str, int] = field(default_factory=dict)

    def add(self, reason: str, score: int):
        self.breakdown[reason] = self.breakdown.get(reason, 0) + score
        self.total += score

    @property
    def level(self) -> str:
        if self.total >= 70: return "CRITICAL"
        if self.total >= 50: return "HIGH"
        if self.total >= 25: return "MEDIUM"
        if self.total >= 10: return "LOW"
        return "CLEAN"

    @property
    def level_color(self) -> str:
        return {
            "CRITICAL": C.RED + C.BOLD,
            "HIGH":     C.RED,
            "MEDIUM":   C.ORANGE,
            "LOW":      C.YELLOW,
            "CLEAN":    C.GREEN,
        }.get(self.level, C.WHITE)
