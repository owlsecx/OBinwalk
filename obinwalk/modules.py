from __future__ import annotations

from .save_helpers import _save_batch_html
from .save_helpers import _save_html
from . import configuration

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Dict, List, Set

from .banner import banner
from .carve import _save_markdown, extract_carved_embeds, hex_dump
from .configuration import _CONFIG_FILE, _LAST_REPORT
from .render import _ent_color, print_report
from .embedded import carve_embeds
from .forensic_engine import ForensicEngine
from .helpers import _format_size, _prompt, _prompt_bool, _prompt_float, _prompt_int, _prompt_path, alert, clear, err, hi, nfo, ok, print_header, row, section, ts_compact, warn
from .live_log_callback import _run_scan
from .byte_freq import SafeCounter, shannon_entropy_bytes
from .save_helpers import _save_batch_csv, _save_json
from .terminal_colors import C, color
from .yara_like_rules import BUILTIN_YARA_RULES

def module_scan_file():
    global _LAST_REPORT
    clear(); banner()
    print_header("Scan File")
    print()

    path = _prompt_path("File path to analyze")
    if not path:
        return
    if not os.access(path, os.R_OK):
        err("Permission denied."); return

    verbose = _prompt_bool("Verbose output?", False)
    print()
    nfo(f"Analyzing: {path}")

    report = _run_scan(path, verbose)
    if report is None:
        return
    _LAST_REPORT = report

    print_header("Forensic Report")
    print_report(report, configuration._CFG)

    if configuration._CFG.save_json:
        p = _save_json(report, configuration._CFG.output_dir)
        ok(f"JSON saved: {p}")
    if configuration._CFG.save_html:
        ok(f"HTML saved: {_save_html(report, configuration._CFG.output_dir)}")

    embeds = report.get("embedded_objects") or []
    if embeds and _prompt_bool(f"Carve-extract {len(embeds)} embedded object(s)?", False):
        out_sub = os.path.join(configuration._CFG.output_dir, f"carved_{ts_compact()}")
        written = extract_carved_embeds(path, embeds, out_sub)
        if written:
            hi(f"Extracted {len(written)} → {out_sub}")


def module_batch():
    global _LAST_REPORT
    clear(); banner()
    print_header("Batch Scan")
    print()

    folder = _prompt_path("Folder path", must_exist=True)
    if not folder or not os.path.isdir(folder):
        err("Not a directory."); return

    recursive = _prompt_bool("Recursive scan?", False)

    if recursive:
        files = [str(p) for p in Path(folder).rglob("*") if p.is_file()]
    else:
        files = [os.path.join(folder, f)
                 for f in os.listdir(folder)
                 if os.path.isfile(os.path.join(folder, f))]

    if not files:
        warn("No files found."); return

    ext_filter = _prompt("Filter by extension (blank = all)", "")
    if ext_filter:
        files = [f for f in files if f.lower().endswith(ext_filter.lower())]

    if len(files) > configuration._CFG.max_batch_files:
        warn(f"Capping batch to {configuration._CFG.max_batch_files} files "
             f"(found {len(files)}; raise max_batch_files in Settings).")
        files = files[:configuration._CFG.max_batch_files]
    nfo(f"Found {len(files)} file(s) to scan")
    print()
    results: List[Dict] = []

    for i, fp in enumerate(files, 1):
        fname = os.path.basename(fp)
        nfo(f"[{i}/{len(files)}] {fname[:60]}")
        try:
            r = _run_scan(fp, verbose=False)
            if r:
                en    = r.get("entropy", {})
                ent   = en.get("global", 0.0)
                ec    = _ent_color(ent)
                ts    = r.get("threat_score", {})
                tsl   = ts.get("level","?")
                tslc  = {
                    "CRITICAL": C.RED+C.BOLD, "HIGH": C.RED,
                    "MEDIUM": C.ORANGE, "LOW": C.YELLOW, "CLEAN": C.GREEN,
                }.get(tsl, C.WHITE)
                poly  = "⚠POLY " if r.get("polyglot",{}).get("possible_polyglot") else "      "
                print("  " + color("│", C.YELLOW) + "  " +
                      color(fname[:36].ljust(38), C.WHITE) +
                      color(f"H={ent:.3f} ", ec) +
                      color(poly, C.RED + C.BOLD) +
                      color(f"  {tsl}", tslc))
                results.append(r)
        except Exception as e:
            err(f"{fname}: {e}")

    if results:
        _LAST_REPORT = {"batch": results}
        cp = _save_batch_csv(results, configuration._CFG.output_dir)
        ok(f"Batch CSV: {cp}")
        if configuration._CFG.save_html:
            ok(f"Batch HTML: {_save_batch_html(results, folder, configuration._CFG.output_dir)}")
        if configuration._CFG.save_json:
            for r in results:
                _save_json(r, configuration._CFG.output_dir)
            ok(f"JSON reports saved to: {configuration._CFG.output_dir}")
        print()
        # Summary table
        critical = sum(1 for r in results if r.get("threat_score",{}).get("level") == "CRITICAL")
        high     = sum(1 for r in results if r.get("threat_score",{}).get("level") == "HIGH")
        medium   = sum(1 for r in results if r.get("threat_score",{}).get("level") == "MEDIUM")
        section("Batch Summary")
        row("Total files",   len(results))
        row("Critical",      color(str(critical), C.RED + C.BOLD))
        row("High",          color(str(high),     C.RED))
        row("Medium",        color(str(medium),   C.ORANGE))
        row("Low/Clean",     len(results) - critical - high - medium)


def module_quick_entropy():
    clear(); banner()
    print_header("Quick Entropy Check")
    print()

    path = _prompt_path("File path")
    if not path:
        return

    size    = os.path.getsize(path)
    counter = SafeCounter()
    cfg     = configuration._CFG
    nfo(f"Calculating entropy for {_format_size(size)}…")

    with open(path, "rb") as f:
        while True:
            chunk = f.read(cfg.chunk_size)
            if not chunk:
                break
            counter.update(chunk)

    ent   = counter.entropy()
    ec    = _ent_color(ent)
    level = ("CRITICAL — encrypted/packed"  if ent > 7.5 else
             "HIGH — likely packed"         if ent > 7.0 else
             "MODERATE — possibly compressed" if ent > 6.5 else
             "NORMAL — mixed binary"         if ent > 5.0 else
             "LOW — mostly plaintext")

    # Byte distribution histogram
    dist = counter.byte_distribution()
    printable_ratio = sum(dist.get(i, 0) for i in range(0x20, 0x7F))
    null_ratio      = dist.get(0, 0)

    section("Entropy Result")
    row("File",             os.path.basename(path))
    row("Size",             _format_size(size))
    row("Shannon H",        color(f"{ent:.6f}", ec))
    row("Level",            color(level, ec))
    row("Printable ratio",  f"{printable_ratio*100:.1f}%")
    row("Null byte ratio",  f"{null_ratio*100:.1f}%")

    # Quick histogram (16 ranges)
    section("Byte Distribution (histogram)")
    bar_w = 30
    ranges = [(i*16, (i+1)*16) for i in range(16)]
    for lo, hi in ranges:
        freq = sum(dist.get(b, 0) for b in range(lo, hi))
        filled = int(bar_w * freq)
        bar    = "█" * filled + "░" * (bar_w - filled)
        clr    = C.GREEN if freq < 0.08 else C.YELLOW if freq < 0.15 else C.RED
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"0x{lo:02X}-0x{hi-1:02X}", C.DIM) + "  " +
              color(bar, clr) + color(f"  {freq*100:5.2f}%", C.DIM))


def module_extract_strings():
    clear(); banner()
    print_header("Extract Strings")
    print()

    path = _prompt_path("File path")
    if not path:
        return

    cfg     = configuration._CFG
    engine  = ForensicEngine(cfg, log_cb=lambda m,l: None)
    seen: Set[str]        = set()
    sample: List[str]     = []
    tail_a  = b""
    tail_u  = b""

    with open(path, "rb") as f:
        while True:
            chunk = f.read(cfg.chunk_size)
            if not chunk:
                break
            tail_a, tail_u = engine._extract_strings(
                chunk, tail_a, tail_u, seen, sample,
                cfg.max_strings_sample, cfg.min_string_len)

    nfo(f"Extracted {len(sample)} unique strings.")
    limit = _prompt_int("Show how many?", cfg.show_strings_preview, 1, len(sample) or 1)

    section(f"Strings  ({len(sample)} total)")
    for s in sample[:limit]:
        print("  " + color("│", C.YELLOW) + "  " + color(s[:80], C.DIM + C.WHITE))

    if _prompt_bool("Save all strings to file?"):
        os.makedirs(cfg.output_dir, exist_ok=True)
        safe = re.sub(r'[^\w\.\-]', '_', os.path.basename(path))[:30]
        out  = os.path.join(cfg.output_dir, f"obinwalk_strings_{safe}_{ts_compact()}.txt")
        with open(out, "w", encoding="utf-8") as f:
            f.write("\n".join(sample))
        ok(f"Saved: {out}")


def module_extract_iocs():
    clear(); banner()
    print_header("Extract IOCs")
    print()

    path = _prompt_path("File path")
    if not path:
        return

    cfg    = configuration._CFG
    engine = ForensicEngine(cfg, log_cb=lambda m,l: None)
    iocs: Dict[str, Set] = {
        "urls": set(), "ips": set(), "domains": set(),
        "emails": set(), "paths": set(), "cves": set(),
        "btc": set(), "onion": set(),
        "hashes_md5": set(), "hashes_sha1": set(), "hashes_sha256": set(),
        "mutex": set(), "registry": set(),
    }

    nfo("Extracting IOCs…")
    with open(path, "rb") as f:
        while True:
            chunk = f.read(cfg.chunk_size)
            if not chunk:
                break
            engine._extract_iocs(chunk, iocs)

    for k, v in iocs.items():
        if v:
            section(f"{k.upper()}  ({len(v)} found)")
            for item in sorted(v)[:cfg.show_ioc_preview]:
                print("  " + color("│", C.YELLOW) + "  " +
                      color(str(item)[:80], C.GREEN))

    total = sum(len(v) for v in iocs.values())
    if total == 0:
        warn("No IOCs found.")
        return
    if _prompt_bool("Save IOCs to JSON?"):
        data = {k: sorted(v) for k, v in iocs.items()}
        os.makedirs(cfg.output_dir, exist_ok=True)
        safe = re.sub(r'[^\w\.\-]', '_', os.path.basename(path))[:30]
        out  = os.path.join(cfg.output_dir, f"obinwalk_iocs_{safe}_{ts_compact()}.json")
        with open(out, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        ok(f"Saved: {out}")


def module_yara_scan():
    clear(); banner()
    print_header("YARA Rule Scan")
    print()

    path = _prompt_path("File path")
    if not path:
        return

    nfo(f"Running {len(BUILTIN_YARA_RULES)} built-in YARA rules…")
    size     = os.path.getsize(path)
    read_sz  = min(size, 8 * 1024 * 1024)
    with open(path, "rb") as f:
        data = f.read(read_sz)

    matched = 0
    for rule in BUILTIN_YARA_RULES:
        if rule.match(data):
            matched += 1
            alert(f"MATCH: {rule.name}")
            print("  " + color("│", C.YELLOW) + "    " +
                  color(rule.description, C.DIM + C.WHITE))
            if rule.tags:
                print("  " + color("│", C.YELLOW) + "    " +
                      color("tags: " + ", ".join(rule.tags), C.DIM))
            row("Threat score", f"+{rule.threat}", val_color=C.ORANGE)

    print()
    if matched:
        warn(f"{matched} rule(s) matched.")
    else:
        ok("No YARA rules matched.")


def module_compare():
    clear(); banner()
    print_header("Compare Files")
    print()

    path1 = _prompt_path("First file path")
    if not path1:
        return
    path2 = _prompt_path("Second file path")
    if not path2:
        return

    def _hash_file(p: str) -> Dict[str, str]:
        md5h = hashlib.md5(); sha256h = hashlib.sha256()
        sc   = SafeCounter()
        with open(p, "rb") as f:
            while True:
                ch = f.read(65536)
                if not ch: break
                md5h.update(ch); sha256h.update(ch); sc.update(ch)
        return {
            "md5":     md5h.hexdigest(),
            "sha256":  sha256h.hexdigest(),
            "entropy": sc.entropy(),
            "size":    os.path.getsize(p),
        }

    nfo("Hashing both files…")
    info1 = _hash_file(path1)
    info2 = _hash_file(path2)

    section("Comparison")
    row("File A",     os.path.basename(path1))
    row("File B",     os.path.basename(path2))
    same_md5 = info1["md5"] == info2["md5"]
    row("MD5 match",  color("YES ✔", C.GREEN) if same_md5 else color("NO  ✘", C.RED))
    row("SHA256 match", color("YES ✔", C.GREEN) if info1["sha256"] == info2["sha256"]
        else color("NO  ✘", C.RED))
    row("Size A",     _format_size(info1["size"]))
    row("Size B",     _format_size(info2["size"]))
    delta_ent = info2["entropy"] - info1["entropy"]
    ec1 = _ent_color(info1["entropy"]); ec2 = _ent_color(info2["entropy"])
    row("Entropy A",  color(f"{info1['entropy']:.4f}", ec1))
    row("Entropy B",  color(f"{info2['entropy']:.4f}", ec2))
    row("ΔEntropy",   color(f"{delta_ent:+.4f}", C.ORANGE if abs(delta_ent) > 0.5 else C.GREEN))

    if same_md5:
        ok("Files are IDENTICAL.")
    else:
        warn("Files are DIFFERENT.")


def module_carve_extract():
    clear(); banner()
    print_header("Carve Extract — Dump Embedded Objects")
    print()

    path = _prompt_path("File path to carve")
    if not path:
        return
    if not os.access(path, os.R_OK):
        err("Permission denied."); return

    size = os.path.getsize(path)
    if size == 0:
        err("Empty file."); return
    nfo("Scanning for embedded signatures…")
    embeds = carve_embeds(path, configuration._CFG.max_carve_embeds)
    if not embeds:
        warn("No embedded objects found beyond the primary header.")
        return

    section(f"Detected Embeds  ({len(embeds)})")
    for e in embeds[:30]:
        print("  " + color("│", C.YELLOW) + "  " +
              color(e["type"][:28].ljust(30), C.WHITE) +
              color(f"@ {e['offset']:<14}", C.DIM) +
              color(f"H={e['entropy']:.3f}", _ent_color(e["entropy"])))

    if not _prompt_bool("Extract these to disk?", True):
        return
    out_sub = os.path.join(configuration._CFG.output_dir, f"carved_{ts_compact()}")
    written = extract_carved_embeds(path, embeds, out_sub)
    if written:
        hi(f"Extracted {len(written)} object(s) → {out_sub}")
    else:
        warn("Nothing written.")


def module_hex_dump():
    clear(); banner()
    print_header("Hex Dump Viewer")
    print()

    path = _prompt_path("File path")
    if not path:
        return
    size = os.path.getsize(path)
    nfo(f"File size: {_format_size(size)} ({size} bytes)")

    off_raw = _prompt("Start offset (hex 0x… or decimal)", "0")
    try:
        offset = int(off_raw, 0)
    except ValueError:
        err("Invalid offset."); return
    if offset < 0 or offset >= size:
        err(f"Offset out of range (0 .. {size - 1})."); return

    length = _prompt_int("Bytes to display", min(256, size - offset), 16, 65536)
    length = min(length, size - offset)

    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read(length)

    section(f"Hex Dump  @ {hex(offset)}  ({len(data)} bytes)")
    hex_dump(data, base_offset=offset)

    ent = shannon_entropy_bytes(data)
    row("Window entropy", color(f"{ent:.4f}", _ent_color(ent)))


def module_last_report():
    clear(); banner()
    print_header("Last Report")
    print()

    if _LAST_REPORT is None:
        warn("No report yet — run a scan first."); return

    if "batch" in _LAST_REPORT:
        results = _LAST_REPORT["batch"]
        nfo(f"Batch report: {len(results)} file(s)")
        print()
        for r in results:
            en   = r.get("entropy", {})
            ent  = en.get("global", 0.0)
            ec   = _ent_color(ent)
            ts   = r.get("threat_score", {})
            tsl  = ts.get("level","?")
            tslc = {"CRITICAL": C.RED+C.BOLD, "HIGH": C.RED,
                    "MEDIUM": C.ORANGE, "LOW": C.YELLOW, "CLEAN": C.GREEN,
                    }.get(tsl, C.WHITE)
            print("  " + color("│", C.YELLOW) + "  " +
                  color(r.get("target",{}).get("name","?")[:40].ljust(42), C.WHITE) +
                  color(f"H={ent:.3f}  ", ec) +
                  color(tsl, tslc))
    else:
        print_report(_LAST_REPORT, configuration._CFG)


def module_export():
    clear(); banner()
    print_header("Export Report")
    print()

    if _LAST_REPORT is None:
        warn("No report — run a scan first."); return

    if "batch" in _LAST_REPORT:
        cp = _save_batch_csv(_LAST_REPORT["batch"], configuration._CFG.output_dir)
        ok(f"CSV: {cp}")
        if _prompt_bool("Also save individual JSON reports?"):
            for r in _LAST_REPORT["batch"]:
                _save_json(r, configuration._CFG.output_dir)
            ok(f"JSON reports saved to: {configuration._CFG.output_dir}")
    else:
        p = _save_json(_LAST_REPORT, configuration._CFG.output_dir)
        ok(f"JSON: {p}")
        ok(f"HTML: {_save_html(_LAST_REPORT, configuration._CFG.output_dir)}")
        if _prompt_bool("Also save Markdown report?", True):
            mp = _save_markdown(_LAST_REPORT, configuration._CFG.output_dir)
            ok(f"Markdown: {mp}")


def module_settings():
    clear(); banner()
    print_header("Settings")
    print()
    cfg = configuration._CFG

    section("Engine")
    row("Chunk size",          f"{cfg.chunk_size} bytes")
    row("Entropy window",      f"{cfg.ent_window} bytes")
    row("Entropy step",        f"{cfg.ent_step} bytes")
    row("Entropy threshold",   cfg.ent_threshold)
    row("Max entropy zones",   cfg.ent_max_zones)
    row("Max strings sample",  cfg.max_strings_sample)
    row("Min string length",   cfg.min_string_len)
    row("Max hits/signature",  cfg.max_hits_per_sig)
    row("Max carve embeds",    cfg.max_carve_embeds)
    row("Max carve bytes",     _format_size(cfg.max_carve_bytes))
    row("Max batch files",     cfg.max_batch_files)

    section("Features")
    row("Enable carving",      cfg.enable_carving)
    row("Enable YARA",         cfg.enable_yara_rules)
    row("Enable anti-analysis",cfg.enable_anti_analysis)
    row("Enable import scan",  cfg.enable_import_scan)
    row("Threat threshold",    cfg.threat_score_threshold)

    section("Output")
    row("Output dir",          cfg.output_dir)
    row("Auto-save JSON",      cfg.save_json)
    row("Auto-save HTML",      cfg.save_html)
    row("Save log file",       cfg.save_log)
    row("Strings preview",     cfg.show_strings_preview)
    row("IOC preview",         cfg.show_ioc_preview)
    row("Zones preview",       cfg.show_zones_preview)

    print()
    if not _prompt_bool("Edit settings?"):
        return

    cfg.chunk_size           = _prompt_int("Chunk size",             cfg.chunk_size,         1024, 2097152)
    cfg.ent_window           = _prompt_int("Entropy window",         cfg.ent_window,         512,  65536)
    cfg.ent_step             = _prompt_int("Entropy step",           cfg.ent_step,           256,  65536)
    cfg.ent_threshold        = _prompt_float("Entropy threshold",    cfg.ent_threshold)
    cfg.ent_max_zones        = _prompt_int("Max entropy zones",      cfg.ent_max_zones,      10,   1000)
    cfg.max_strings_sample   = _prompt_int("Max strings sample",     cfg.max_strings_sample, 100,  20000)
    cfg.min_string_len       = _prompt_int("Min string length",      cfg.min_string_len,     3,    32)
    cfg.max_hits_per_sig     = _prompt_int("Max hits/signature",     cfg.max_hits_per_sig,   1,    200)
    cfg.max_carve_embeds     = _prompt_int("Max carve embeds",       cfg.max_carve_embeds,   1,    200)
    cfg.max_carve_bytes      = _prompt_int("Max carve bytes/object", cfg.max_carve_bytes,    1024, 64*1024*1024)
    cfg.max_batch_files      = _prompt_int("Max batch files",        cfg.max_batch_files,    1,    10000)
    cfg.enable_carving       = _prompt_bool("Enable carving?",       cfg.enable_carving)
    cfg.enable_yara_rules    = _prompt_bool("Enable YARA rules?",    cfg.enable_yara_rules)
    cfg.enable_anti_analysis = _prompt_bool("Enable anti-analysis?", cfg.enable_anti_analysis)
    cfg.enable_import_scan   = _prompt_bool("Enable import scan?",   cfg.enable_import_scan)
    cfg.threat_score_threshold = _prompt_int("Threat score threshold", cfg.threat_score_threshold, 0, 200)
    cfg.output_dir           = _prompt("Output directory",           cfg.output_dir)
    cfg.save_json            = _prompt_bool("Auto-save JSON?",       cfg.save_json)
    cfg.save_html            = _prompt_bool("Auto-save HTML?",       cfg.save_html)
    cfg.save_log             = _prompt_bool("Save log file?",        cfg.save_log)
    cfg.show_strings_preview = _prompt_int("Strings preview lines",  cfg.show_strings_preview, 1, 500)
    cfg.show_ioc_preview     = _prompt_int("IOC preview lines",      cfg.show_ioc_preview,     1, 500)
    cfg.show_zones_preview   = _prompt_int("Zones preview lines",    cfg.show_zones_preview,   1, 100)

    cfg.save(_CONFIG_FILE)
    ok(f"Settings saved to {_CONFIG_FILE}")
