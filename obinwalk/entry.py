"""Program entry point (synthesised from the original __main__ block)."""

from __future__ import annotations

import os
import signal
import sys
import traceback

from . import configuration
from . import terminal_colors as ui
from .terminal_colors import C, _logger, _setup_file_logging, color, set_no_color
from .configuration import OBinwalkConfig, _CONFIG_FILE
from .helpers import ts_compact
from .argument_parser import build_argparser, _sigint_handler
from .cli import cli_main
from .main_menu import main_menu


def main() -> None:
    signal.signal(signal.SIGINT, _sigint_handler)

    # Load persisted config if present
    if os.path.isfile(_CONFIG_FILE):
        try:
            configuration._CFG = OBinwalkConfig.load(_CONFIG_FILE)
        except Exception:
            configuration._CFG = OBinwalkConfig()

    parser = build_argparser()
    args = parser.parse_args()

    has_cli = any([args.scan, args.batch, args.entropy, args.carve])

    try:
        if has_cli:
            cli_main(args)
        else:
            # Apply any CLI flags even in interactive mode
            if args.no_color:
                set_no_color(True)
            if args.config and os.path.isfile(args.config):
                configuration._CFG = OBinwalkConfig.load(args.config)
            if args.output:
                configuration._CFG.output_dir = args.output
            if configuration._CFG.save_log:
                os.makedirs(configuration._CFG.output_dir, exist_ok=True)
                _setup_file_logging(
                    os.path.join(configuration._CFG.output_dir, f"obinwalk_{ts_compact()}.log"))
            main_menu()
    except KeyboardInterrupt:
        print(color("\n\n  [✔] Terminated — owlsec.org  🦉\n", C.YELLOW))
    except SystemExit as e:
        sys.exit(e.code)
    except Exception as e:
        print(color(f"\n  [✘] Fatal error: {e}", C.RED))
        if configuration._CFG.verbose:
            traceback.print_exc()
        _logger.exception("Fatal error", exc_info=e)
        sys.exit(1)
