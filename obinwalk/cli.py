from __future__ import annotations

from .save_helpers import _save_batch_html
from .save_helpers import _save_html
import argparse
import json
import os
import sys
from pathlib import Path

from . import configuration

from . import terminal_colors as ui
from .terminal_colors import set_no_color
from .banner import banner
from .carve import extract_carved_embeds
from .configuration import OBinwalkConfig
from .render import _ent_color, print_report
from .embedded import carve_embeds
from .helpers import hi, ok, ts_compact, warn
from .live_log_callback import _run_scan
from .main_menu import main_menu
from .byte_freq import SafeCounter
from .save_helpers import _save_batch_csv, _save_json
from .terminal_colors import C, _setup_file_logging, color

def cli_main(args: argparse.Namespace):

    if args.no_color:
        set_no_color(True)
    if args.config:
        try:
            configuration._CFG = OBinwalkConfig.load(args.config)
        except (OSError, ValueError, TypeError) as e:
            print(color(f"[✘] Configuration not read: {e}", C.RED), file=sys.stderr)
            sys.exit(5)
    if args.output:
        configuration._CFG.output_dir = args.output
    if args.verbose:
        configuration._CFG.verbose = True
    if args.quiet:
        configuration._CFG.quiet = True
    if args.json_stdout and not args.verbose:
        configuration._CFG.quiet = True  # keep stdout JSON-clean

    if configuration._CFG.save_log:
        os.makedirs(configuration._CFG.output_dir, exist_ok=True)
        _setup_file_logging(os.path.join(configuration._CFG.output_dir, f"obinwalk_{ts_compact()}.log"))

    if args.scan:
        if not os.path.isfile(args.scan):
            print(color(f"[✘] File not found: {args.scan}", C.RED), file=sys.stderr)
            sys.exit(5)
        if not configuration._CFG.quiet:
            banner()
        report = _run_scan(args.scan, verbose=args.verbose)
        if report is None:
            sys.exit(5)
        if not configuration._CFG.quiet:
            print_report(report, configuration._CFG)
        if args.json or configuration._CFG.save_json:
            p = _save_json(report, configuration._CFG.output_dir)
            ok(f"JSON: {p}")
        if configuration._CFG.save_html:
            ok(f"HTML: {_save_html(report, configuration._CFG.output_dir)}")
        if args.json_stdout:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        ts  = report.get("threat_score", {})
        lvl = ts.get("level","CLEAN")
        if not configuration._CFG.quiet:
            tslc = {"CRITICAL": C.RED+C.BOLD, "HIGH": C.RED,
                    "MEDIUM": C.ORANGE, "LOW": C.YELLOW, "CLEAN": C.GREEN,
                    }.get(lvl, C.WHITE)
            print(color(f"\n  Threat level: {lvl}  ({ts.get('total',0)} pts)\n", tslc))
        # Exit code based on threat level
        exit_codes = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "CLEAN": 0}
        sys.exit(exit_codes.get(lvl, 0))

    elif args.batch:
        if not os.path.isdir(args.batch):
            print(color(f"[✘] Directory not found: {args.batch}", C.RED), file=sys.stderr)
            sys.exit(5)
        if not args.quiet:
            banner()
        files = [str(p) for p in Path(args.batch).rglob("*") if p.is_file()]
        results = []
        for fp in files:
            r = _run_scan(fp, verbose=False)
            if r:
                results.append(r)
        if results:
            cp = _save_batch_csv(results, configuration._CFG.output_dir)
            if not args.quiet:
                ok(f"Batch CSV: {cp}")
                if configuration._CFG.save_html:
                    ok(f"Batch HTML: {_save_batch_html(results, args.batch, configuration._CFG.output_dir)}")
            sys.exit(0)
        print(color(f"[✘] No readable file in {args.batch}", C.RED), file=sys.stderr)
        sys.exit(5)

    elif args.carve:
        if not os.path.isfile(args.carve):
            print(color(f"[✘] File not found: {args.carve}", C.RED), file=sys.stderr)
            sys.exit(5)
        embeds = carve_embeds(args.carve, configuration._CFG.max_carve_embeds)
        if not embeds:
            if args.json_stdout:
                print(json.dumps({"carved": [], "count": 0}, indent=2))
            elif not args.quiet:
                warn("No embedded objects found.")
            sys.exit(0)
        out_sub = os.path.join(configuration._CFG.output_dir, f"carved_{ts_compact()}")
        written = extract_carved_embeds(args.carve, embeds, out_sub)
        if args.json_stdout:
            print(json.dumps({"carved": written, "count": len(written)}, indent=2))
        elif not args.quiet:
            hi(f"Extracted {len(written)} object(s) → {out_sub}")
        sys.exit(0 if written else 1)

    elif args.entropy:
        if not os.path.isfile(args.entropy):
            print(color(f"[✘] File not found: {args.entropy}", C.RED), file=sys.stderr)
            sys.exit(5)
        counter = SafeCounter()
        with open(args.entropy, "rb") as f:
            while True:
                ch = f.read(configuration._CFG.chunk_size)
                if not ch: break
                counter.update(ch)
        ent = counter.entropy()
        if args.json_stdout:
            print(json.dumps({"entropy": ent, "file": args.entropy}))
        else:
            print(color(f"  H = {ent:.6f}  [{args.entropy}]", _ent_color(ent)))
        sys.exit(0)

    else:
        # Interactive mode fallback
        main_menu()
