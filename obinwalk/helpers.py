from __future__ import annotations

from . import configuration

import datetime
import os
import sys
import threading
import time
from typing import Any, Optional


from .terminal_colors import C, _logger, color

def clear():
    os.system("cls" if os.name == "nt" else "clear")


def pause():
    input(color("\n  [↩] Press Enter to continue...", C.YELLOW))


def print_header(title: str, width: int = 68):
    print()
    print(color("─" * width, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * width, C.CYAN))


def section(title: str):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))


def row(key: str, val: Any, width: int = 26, val_color: str = None):
    vc  = val_color or C.WHITE
    pad = max(width - len(str(key)), 1)
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * pad, C.CYAN) +
          color(str(val), vc))


def _quiet() -> bool:
    try:
        return bool(configuration._CFG.quiet)
    except Exception:
        return False


def ok(msg: str):
    if not _quiet():
        print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))


def err(msg: str):
    if not _quiet():
        print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED), file=sys.stderr)
    _logger.error(msg)


def warn(msg: str):
    if not _quiet():
        print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))
    _logger.warning(msg)


def nfo(msg: str):
    if not _quiet():
        print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))
    _logger.info(msg)


def alert(msg: str):
    if not _quiet():
        print("  " + color("[ALERT]", C.RED + C.BOLD) + "  " + color(msg, C.ORANGE + C.BOLD))
    _logger.warning("ALERT: " + msg)


def hi(msg: str):
    """High-importance informational."""
    if not _quiet():
        print("  " + color("[★]", C.LIME) + "  " + color(msg, C.LIME))
    _logger.info("HI: " + msg)


def now_str() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ts_compact() -> str:
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def _format_size(n: int) -> str:
    if not isinstance(n, (int, float)):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        val = input(color("  [»] ", C.YELLOW) +
                    color(f"{label}{hint}: ", C.WHITE)).strip()
    except (EOFError, KeyboardInterrupt):
        return default
    return val if val else default


def _prompt_int(label: str, default: int,
                lo: int = 1, hi: int = 999_999_999) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default


def _prompt_float(label: str, default: float) -> float:
    raw = _prompt(label, str(default))
    try:
        return float(raw)
    except ValueError:
        return default


def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(color("  [»] ", C.YELLOW) +
                    color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return default
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")


def _prompt_path(label: str, must_exist: bool = True) -> Optional[str]:
    p = _prompt(label)
    if not p:
        return None
    p = os.path.expanduser(p)
    if must_exist and not os.path.exists(p):
        err(f"Path not found: {p}")
        return None
    return p


def spinner(msg: str, stop_event: threading.Event):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    i = 0
    while not stop_event.is_set():
        print(f"\r  {color(frames[i % len(frames)], C.CYAN)}  "
              f"{color(msg, C.DIM + C.WHITE)}", end="", flush=True)
        i += 1
        time.sleep(0.1)
    print("\r" + " " * (len(msg) + 14) + "\r", end="", flush=True)


def progress_bar(pct: float, width: int = 30) -> str:
    filled = int(width * pct / 100)
    bar    = "█" * filled + "░" * (width - filled)
    clr    = C.GREEN if pct < 60 else C.YELLOW if pct < 85 else C.RED
    return color(f"[{bar}] {pct:5.1f}%", clr)
