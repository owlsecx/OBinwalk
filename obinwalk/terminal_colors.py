from __future__ import annotations

import logging
import os
import re
import sys

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    PURPLE  = "\033[38;5;135m"
    LIME    = "\033[38;5;154m"
    TEAL    = "\033[38;5;51m"
    PINK    = "\033[38;5;213m"
    UNDER   = "\033[4m"


_NO_COLOR = not sys.stdout.isatty() or os.environ.get("NO_COLOR")


def color(text: str, clr: str) -> str:
    if _NO_COLOR:
        return str(text)
    return clr + str(text) + C.RESET


def strip_ansi(s: str) -> str:
    return re.sub(r'\033\[[0-9;]*m', '', s)


_logger = logging.getLogger("obinwalk")


def _setup_file_logging(log_path: str):
    fh = logging.FileHandler(log_path, encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s  %(levelname)-8s  %(message)s"))
    _logger.addHandler(fh)
    _logger.setLevel(logging.DEBUG)


def set_no_color(flag: bool = True) -> None:
    global _NO_COLOR
    _NO_COLOR = flag
