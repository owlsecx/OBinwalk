from __future__ import annotations

from typing import Dict

from .configuration import OBinwalkConfig
from .helpers import alert, nfo, row, section, warn
from .terminal_colors import C, color

def _ent_color(e: float) -> str:
    if e > 7.5: return C.RED + C.BOLD
    if e > 7.0: return C.RED
    if e > 6.5: return C.ORANGE
    if e > 5.0: return C.YELLOW
    return C.GREEN


def print_report(r: Dict, cfg: OBinwalkConfig):
    t   = r.get("target",  {})
    h   = r.get("hashes",  {})
    fmt = r.get("format",  {})
    en  = r.get("entropy", {})
    pe  = fmt.get("pe")  or {}
    elf = fmt.get("elf") or {}
    mc  = fmt.get("macho") or {}
    ts  = r.get("threat_score", {})

    # ── Target ──────────────────────────────────────────────
    section("Target")
    row("File",      t.get("name","—"))
    row("Extension", t.get("extension","—"), val_color=C.DIM)
    row("Size",      t.get("size_human","—"))
    row("Path",      t.get("path","—")[:70], val_color=C.DIM)
    row("Scan start",r.get("started_at","—"),  val_color=C.DIM)
    row("Scan end",  r.get("completed_at","—"),val_color=C.DIM)

    # ── Hashes ──────────────────────────────────────────────
    section("Hashes")
    row("MD5",    h.get("md5",   "—"), val_color=C.DIM)
    row("SHA1",   h.get("sha1",  "—"), val_color=C.DIM)
    row("SHA256", h.get("sha256","—"), val_color=C.DIM)
    row("SHA512", (h.get("sha512","—"))[:64] + "…", val_color=C.DIM)

    # ── Threat score ────────────────────────────────────────
    section("Threat Score")
    ts_total = ts.get("total", 0)
    ts_level = ts.get("level", "CLEAN")
    ts_clr   = {
        "CRITICAL": C.RED + C.BOLD, "HIGH": C.RED,
        "MEDIUM":   C.ORANGE,       "LOW":  C.YELLOW,
        "CLEAN":    C.GREEN,
    }.get(ts_level, C.WHITE)
    row("Score", color(f"{ts_total}", ts_clr), val_color=ts_clr)
    row("Level", color(ts_level, ts_clr + C.BOLD))
    bkd = ts.get("breakdown", {})
    if bkd:
        for reason, score in sorted(bkd.items(), key=lambda x: -x[1])[:8]:
            print("  " + color("│", C.YELLOW) + "    " +
                  color(f"+{score:<4}", C.ORANGE) +
                  color(reason[:50], C.DIM + C.WHITE))

    # ── Format ──────────────────────────────────────────────
    section("Binary Format")
    if pe:
        row("Format",      color("PE/Windows", C.YELLOW))
        row("Arch",        pe.get("arch","—"))
        row("Machine",     pe.get("machine","—"))
        row("Sections",    pe.get("num_sections","—"))
        row("Entry Point", pe.get("entry_point","—"), val_color=C.DIM)
        row("Image Base",  pe.get("image_base","—"),  val_color=C.DIM)
        row("Subsystem",   pe.get("subsystem","—"))
        row("Compiled",    pe.get("timestamp_dt","—"), val_color=C.DIM)
        row("DLL",         color("YES", C.ORANGE) if pe.get("is_dll") else "No")
        row("Rich Header", color("YES", C.CYAN) if pe.get("rich_header") else "No")
        if pe.get("characteristics"):
            row("Flags", " ".join(pe["characteristics"])[:60], val_color=C.DIM)
    elif elf:
        row("Format",    color("ELF/Linux", C.YELLOW))
        row("Bits",      f"{elf.get('bits','?')}-bit")
        row("Endian",    elf.get("endian","—"))
        row("Type",      elf.get("type","—"))
        row("Machine",   elf.get("machine","—"))
        row("OS/ABI",    elf.get("os_abi","—"))
        row("Entry",     elf.get("entry_point","—"), val_color=C.DIM)
        row("PHdrs",     elf.get("program_headers","—"))
        row("SHdrs",     elf.get("section_headers","—"))
    elif mc:
        row("Format",    color("Mach-O/macOS", C.YELLOW))
        row("Bits",      mc.get("bits","—"))
        row("Endian",    mc.get("endian","—"))
        row("Type",      mc.get("type","—"))
        row("CPU",       mc.get("cputype","—"))
    else:
        row("Format",    color("Unknown / Data", C.DIM))

    # ── Entropy ─────────────────────────────────────────────
    section("Entropy")
    ent = en.get("global", 0.0)
    ec  = _ent_color(ent)
    row("Global H",  color(f"{ent:.6f}", ec))
    row("Level",     color(en.get("assessment","—").upper(), ec))
    zones = r.get("entropy_zones", [])
    if zones:
        row("High-entropy zones", color(str(len(zones)), C.ORANGE), val_color=C.ORANGE)
        for z in zones[:cfg.show_zones_preview]:
            zc = _ent_color(z["entropy"])
            print("  " + color("│", C.YELLOW) + "    " +
                  color(f"offset={z['offset']:<14}", C.DIM) +
                  color(f"H={z['entropy']:.4f}", zc))

    # ── PE section entropy ───────────────────────────────────
    pse = r.get("pe_section_entropy", [])
    if pse:
        section("PE Section Entropy")
        for s in pse[:10]:
            sc = _ent_color(s["entropy"])
            pk = color("  [PACKED]", C.RED + C.BOLD) if s.get("packed") else ""
            fl = ",".join(s.get("flags",[]))[:20]
            print("  " + color("│", C.YELLOW) + "  " +
                  color(s["name"][:12].ljust(14), C.WHITE) +
                  color(f"H={s['entropy']:.4f}", sc) +
                  color(f"  [{fl}]", C.DIM) + pk)

    # ── Signatures ──────────────────────────────────────────
    section("Signatures")
    sigs = r.get("signatures", [])
    if sigs:
        for s in sigs:
            cc = (C.RED    if s["category"] in ("EXEC","SHELL") else
                  C.ORANGE if s["category"] in ("ARC","DB","SCRIPT") else
                  C.CYAN   if s["category"] in ("IMAGE","AUDIO","MEDIA") else
                  C.MAGENTA if s["category"] == "CERT" else C.DIM)
            print("  " + color("│", C.YELLOW) + "  " +
                  color(s["category"].ljust(10), cc) +
                  color(s["description"][:40].ljust(42), C.WHITE) +
                  color(f" hits={s['hit_count']}", C.DIM))
    else:
        nfo("No known signatures found.")

    # ── Polyglot ────────────────────────────────────────────
    poly = r.get("polyglot", {})
    if poly.get("possible_polyglot"):
        section("Another file behind the end")
        alert(f"Behind the end of this file: {list(poly['categories'].keys())}")
        if poly.get("has_executable"):
            alert("Embedded executable content detected!")

    # ── Packers ─────────────────────────────────────────────
    packers = r.get("packers", [])
    if packers:
        section("Packer / Protector Detected")
        for p in packers:
            warn(p)

    # ── Anti-analysis ────────────────────────────────────────
    anti = r.get("anti_analysis", [])
    if anti:
        section(f"Anti-Analysis Techniques  ({len(anti)})")
        for a in anti[:15]:
            alert(a)

    # ── Suspicious imports ───────────────────────────────────
    imports = r.get("suspicious_imports", [])
    if imports:
        section(f"Suspicious Imports  ({len(imports)})")
        for imp in imports[:15]:
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"+{imp['threat_score']:<4}", C.ORANGE) +
                  color(f"{imp['import'][:30].ljust(32)}", C.WHITE) +
                  color(imp["description"][:30], C.DIM))

    # ── YARA matches ─────────────────────────────────────────
    yara = r.get("yara_matches", [])
    if yara:
        section(f"YARA Matches  ({len(yara)})")
        for m in yara:
            alert(f"{m['rule']} — {m['description']}")
            if m.get("tags"):
                print("  " + color("│", C.YELLOW) +
                      "    " + color("tags: " + ", ".join(m["tags"]), C.DIM))

    # ── Embedded objects ────────────────────────────────────
    embeds = r.get("embedded_objects", [])
    if embeds:
        section(f"Embedded Objects  ({len(embeds)})")
        for e in embeds[:15]:
            ec2 = _ent_color(e["entropy"])
            print("  " + color("│", C.YELLOW) + "  " +
                  color(e["type"][:28].ljust(30), C.WHITE) +
                  color(f"@ {e['offset']:<14}", C.DIM) +
                  color(f"H={e['entropy']:.3f}", ec2) + color(f"  {e['size']} bytes, {e['state']}", C.DIM))

    # ── IOC summary ─────────────────────────────────────────
    iocs = r.get("iocs", {})
    ioc_total = sum(len(v) for v in iocs.values())
    if ioc_total:
        section(f"IOC Summary  ({ioc_total} total)")
        for k, v in iocs.items():
            if v:
                row(k.replace("_"," ").capitalize(), len(v), val_color=C.MAGENTA)
        ioc_preview_keys = ["urls","ips","onion","btc","registry","mutex","cves"]
        for k in ioc_preview_keys:
            items = iocs.get(k, [])
            if items:
                print("  " + color("│", C.YELLOW) + "  " +
                      color(f"{k.upper()}:", C.CYAN + C.BOLD))
                for item in sorted(items)[:cfg.show_ioc_preview]:
                    print("  " + color("│", C.YELLOW) +
                          "    " + color(str(item)[:80], C.GREEN))

    # ── Strings sample ───────────────────────────────────────
    strings = r.get("strings_sample", [])
    if strings:
        section(f"Strings Sample  ({len(strings)} total)")
        for s in strings[:cfg.show_strings_preview]:
            print("  " + color("│", C.YELLOW) + "  " +
                  color(s[:80], C.DIM + C.WHITE))
