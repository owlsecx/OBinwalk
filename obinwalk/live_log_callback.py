from __future__ import annotations

from . import configuration

import threading
from typing import Dict, Optional


from .forensic_engine import ForensicEngine
from .helpers import err, progress_bar
from .terminal_colors import C, _logger, color, strip_ansi

_LOG_LEVEL_COLOR = {
    "header": C.CYAN + C.BOLD,
    "sig":    C.GREEN,
    "warn":   C.ORANGE,
    "alert":  C.RED + C.BOLD,
    "status": C.DIM,
    "info":   C.DIM + C.WHITE,
}


def _live_log(msg: str, level: str = "info"):
    clr = _LOG_LEVEL_COLOR.get(level, C.DIM + C.WHITE)
    print("  " + color(msg[:100], clr))
    _logger.debug(strip_ansi(msg))


def _run_scan(path: str, verbose: bool = False) -> Optional[Dict]:
    cfg     = configuration._CFG
    log_cb  = _live_log if verbose or cfg.verbose else lambda m, l: _logger.debug(strip_ansi(m))
    last_pct= [0.0]
    quiet   = bool(cfg.quiet)

    def prog_cb(pct: float):
        if quiet:
            return
        if pct - last_pct[0] >= 2.0 or pct >= 100.0:
            bar = progress_bar(pct)
            print(f"\r  {bar}  ", end="", flush=True)
            last_pct[0] = pct

    engine  = ForensicEngine(cfg, log_cb=log_cb, progress_cb=prog_cb)
    result  = [None]
    exc     = [None]

    def run():
        try:
            result[0] = engine.analyze(path)
        except Exception as e:
            exc[0] = e

    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join()

    if not quiet:
        print()  # newline after progress bar
    if exc[0]:
        err(f"Engine error: {exc[0]}")
        _logger.exception("Engine error", exc_info=exc[0])
        return None
    return result[0]
