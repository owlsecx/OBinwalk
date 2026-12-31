from __future__ import annotations

from .terminal_colors import C, color, strip_ansi

def show_help():
    print()
    print(color("╔" + "═" * 66 + "╗", C.CYAN))
    _hrow = lambda t: (
        print(color("║", C.CYAN) + color(f"  {t}", C.BOLD + C.WHITE).ljust(67) + color("║", C.CYAN))
    )
    def _hsep():
        print(color("╠" + "═" * 66 + "╣", C.CYAN))
    def _hline(text, indent="  │  "):
        raw = strip_ansi(text)
        pad = 66 - len(indent) - len(raw)
        print(color("║", C.CYAN) + indent + text + " " * max(pad, 0) + color("║", C.CYAN))

    _hrow("  OBinwalk v2.0.0 — Help & Usage")
    _hsep()

    sections = [
        ("DESCRIPTION", [
            "Professional binary forensic engine for malware analysis.",
            "Bounded-memory streaming, suitable for large firmware images.",
        ]),
        ("MODES", [
            "[1]  Scan File         — full forensic scan",
            "[2]  Batch Scan        — scan all files in a folder",
            "[3]  Quick Entropy     — entropy check only",
            "[4]  Extract Strings   — ASCII + UTF-8 + UTF-16LE",
            "[5]  Extract IOCs      — URLs, IPs, emails, onion, btc, CVEs…",
            "[6]  YARA Scan         — built-in YARA-like rule matching",
            "[7]  Compare Files     — hash/entropy diff between two files",
            "[8]  Carve Extract     — dump embedded objects to disk",
            "[9]  Hex Dump          — inspect bytes at an offset",
            "[A]  Last Report       — view last scan",
            "[E]  Export            — JSON / HTML / CSV / Markdown",
            "[S]  Settings          — configure engine & output",
        ]),
        ("WHAT IT DOES", [
            "Correct PE optional-header + section parsing (entry/base/flags)",
            "Carve-extract: dump embedded ELF/PE/ZIP/PDF/… to disk",
            "Hex dump viewer at arbitrary file offset",
            "Markdown forensic report export",
            "Batch scan hard-cap (max_batch_files) + SafeCounter speedup",
            "Mach-O / ELF extended fields · YARA-like rules · Threat Score",
            "Packer fingerprinting · Anti-analysis · Suspicious imports",
            "IOC suite: BTC, .onion, mutex, registry, CVE, hashes",
            "CLI: --scan / --batch / --entropy / --carve / --json-stdout",
        ]),
        ("ENTROPY LEVELS", [
            color("HIGH     > 7.5  ", C.RED + C.BOLD)   + "encrypted / packed",
            color("ELEVATED > 7.0  ", C.RED)              + "likely packed",
            color("MODERATE > 6.5  ", C.ORANGE)           + "possibly compressed",
            color("NORMAL   > 5.0  ", C.YELLOW)           + "mixed binary/text",
            color("LOW      ≤ 5.0  ", C.GREEN)             + "plaintext / data",
        ]),
    ]
    for title, lines in sections:
        _hline(color("┌─ " + title, C.YELLOW + C.BOLD), "  ")
        for line in lines:
            _hline(line, "  │  ")
        print(color("║", C.CYAN) + " " * 66 + color("║", C.CYAN))
    print(color("╚" + "═" * 66 + "╝", C.CYAN))
    print()
