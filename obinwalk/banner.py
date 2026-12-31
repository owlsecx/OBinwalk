from __future__ import annotations

import shutil

from .identity import __author__, __version__, __website__
from .terminal_colors import C, color

_BANNER_ART = r"""
  ██████╗ ██████╗ ██╗███╗   ██╗██╗    ██╗ █████╗ ██╗     ██╗  ██╗
 ██╔═══██╗██╔══██╗██║████╗  ██║██║    ██║██╔══██╗██║     ██║ ██╔╝
 ██║   ██║██████╔╝██║██╔██╗ ██║██║ █╗ ██║███████║██║     █████╔╝
 ██║   ██║██╔══██╗██║██║╚██╗██║██║███╗██║██╔══██║██║     ██╔═██╗
 ╚██████╔╝██████╔╝██║██║ ╚████║╚███╔███╔╝██║  ██║███████╗██║  ██╗
  ╚═════╝ ╚═════╝ ╚═╝╚═╝  ╚═══╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
"""


def banner():
    w = shutil.get_terminal_size((80, 24)).columns
    print(color(_BANNER_ART, C.CYAN))
    print(color(f"  Binary Forensic Analyzer  v{__version__}".center(66), C.MAGENTA + C.BOLD))
    print(color("  Signatures · Entropy · PE/ELF/Mach-O · IOC · YARA · Packer · Carving".center(66), C.WHITE))
    print()
    print(color("  Developer : ", C.DIM) + color(__author__, C.CYAN) +
          color("   |   Website : ", C.DIM) + color(__website__, C.CYAN))
    print(color("─" * min(w, 68), C.CYAN))
    print()
