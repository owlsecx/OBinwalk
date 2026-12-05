from __future__ import annotations

import sys

from .banner import banner
from .help import show_help
from .helpers import clear, err, now_str, pause
from .modules import module_batch, module_carve_extract, module_compare, module_export, module_extract_iocs, module_extract_strings, module_hex_dump, module_last_report, module_quick_entropy, module_scan_file, module_settings, module_yara_scan
from .terminal_colors import C, color

def main_menu():
    items = [
        ("1", "Scan File         ", "Full forensic scan — hashes, sigs, entropy, IOC, YARA", C.GREEN),
        ("2", "Batch Scan        ", "Scan all files in a folder (recursive optional)",        C.CYAN),
        ("3", "Quick Entropy     ", "Fast entropy + byte histogram",                          C.YELLOW),
        ("4", "Extract Strings   ", "ASCII + UTF-8 + UTF-16LE string extraction",             C.MAGENTA),
        ("5", "Extract IOCs      ", "URLs · IPs · BTC · Onion · CVEs · Mutex · Registry",    C.ORANGE),
        ("6", "YARA Scan         ", "Built-in YARA-like rule matching",                       C.LIME),
        ("7", "Compare Files     ", "Hash + entropy diff between two files",                  C.TEAL),
        ("8", "Carve Extract     ", "Dump embedded ELF/PE/ZIP/PDF objects to disk",          C.PINK),
        ("9", "Hex Dump          ", "Inspect raw bytes at an arbitrary offset",               C.PURPLE),
        ("A", "Last Report       ", "View previous scan results",                             C.BLUE),
        ("E", "Export            ", "Save report as JSON / CSV / Markdown",                   C.DIM + C.WHITE),
        ("S", "Settings          ", "Engine, output, thresholds, features",                   C.DIM + C.WHITE),
    ]

    while True:
        clear()
        banner()
        print(color("  " + now_str(), C.DIM))
        print()

        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) + " " +
                  color("─ " + desc, C.DIM))

        print()
        print(color("  [H]", C.YELLOW) + color("  Help", C.WHITE) +
              color("   ─ Detailed reference", C.DIM))
        print(color("  [0]", C.RED)    + color("  Exit", C.WHITE))
        print()
        print(color("─" * 68, C.CYAN))

        try:
            choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except (EOFError, KeyboardInterrupt):
            choice = "0"

        dispatch = {
            "0": lambda: (print(color("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN)), sys.exit(0)),
            "H": lambda: (clear(), banner(), show_help(), pause()),
            "1": lambda: (module_scan_file(),      pause()),
            "2": lambda: (module_batch(),          pause()),
            "3": lambda: (module_quick_entropy(),  pause()),
            "4": lambda: (module_extract_strings(),pause()),
            "5": lambda: (module_extract_iocs(),   pause()),
            "6": lambda: (module_yara_scan(),      pause()),
            "7": lambda: (module_compare(),        pause()),
            "8": lambda: (module_carve_extract(),  pause()),
            "9": lambda: (module_hex_dump(),       pause()),
            "A": lambda: (module_last_report(),    pause()),
            "E": lambda: (module_export(),         pause()),
            "S": lambda: (module_settings(),       pause()),
        }

        fn = dispatch.get(choice)
        if fn:
            fn()
        else:
            err("Invalid option."); pause()
