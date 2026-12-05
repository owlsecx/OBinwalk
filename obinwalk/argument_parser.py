from __future__ import annotations

import argparse
import sys

from . import __version__, __website__
from .configuration import OBinwalkConfig
from .terminal_colors import C, color

def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog        = "obinwalk",
        description = f"OBinwalk v{__version__} — Binary Forensic Analyzer  ({__website__})",
        formatter_class = argparse.RawDescriptionHelpFormatter,
        epilog = """
Examples:
  obinwalk.py                          # Interactive menu
  obinwalk.py --scan malware.exe       # Scan single file
  obinwalk.py --scan sample.bin --json # Scan + save JSON
  obinwalk.py --scan sample.bin --json-stdout | jq .threat_score
  obinwalk.py --batch /samples/        # Batch scan folder
  obinwalk.py --entropy firmware.bin   # Quick entropy only
  obinwalk.py --carve firmware.bin -o carved/  # Extract embeds
  obinwalk.py --scan sample.bin --no-color --quiet  # CI/CD mode

Exit codes (--scan):
  0 = CLEAN  1 = LOW  2 = MEDIUM  3 = HIGH  4 = CRITICAL
""")
    p.add_argument("--scan",       metavar="FILE",    help="Scan a single file")
    p.add_argument("--batch",      metavar="DIR",     help="Batch scan a directory")
    p.add_argument("--entropy",    metavar="FILE",    help="Quick entropy check only")
    p.add_argument("--carve",      metavar="FILE",    help="Carve embedded objects from FILE to output dir")
    p.add_argument("--json",       action="store_true", help="Save JSON report to output dir")
    p.add_argument("--json-stdout",action="store_true", help="Print JSON report to stdout")
    p.add_argument("--output","-o",metavar="DIR",     help=f"Output directory (default: {OBinwalkConfig().output_dir})")
    p.add_argument("--config",     metavar="FILE",    help="Load config JSON file")
    p.add_argument("--verbose","-v",action="store_true",help="Verbose live output")
    p.add_argument("--quiet","-q", action="store_true", help="Suppress all output except JSON")
    p.add_argument("--no-color",   action="store_true", help="Disable ANSI colors")
    p.add_argument("--version",    action="version",  version=f"OBinwalk v{__version__}")
    return p


def _sigint_handler(sig, frame):
    print(color("\n\n  [!] Interrupted — owlsec.org  🦉\n", C.YELLOW))
    sys.exit(0)
