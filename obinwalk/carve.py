from __future__ import annotations

from . import configuration

import os
import re
import struct
from pathlib import Path
from typing import Dict, List

from . import __version__

from .helpers import _format_size, ok, ts_compact, warn
from .terminal_colors import C, color

def _estimate_carve_size(data: bytes, offset: int, magic: bytes) -> int:
    """Best-effort size of an embedded object starting at offset."""
    rem = len(data) - offset
    if rem <= 0:
        return 0
    chunk = data[offset:]
    try:
        if magic == b'MZ' and len(chunk) >= 0x40:
            e_lfanew = struct.unpack_from("<I", chunk, 0x3C)[0]
            if 0 < e_lfanew < len(chunk) - 0x18 and chunk[e_lfanew:e_lfanew+4] == b"PE\x00\x00":
                opt_size = struct.unpack_from("<H", chunk, e_lfanew + 20)[0]
                num_sec  = struct.unpack_from("<H", chunk, e_lfanew + 6)[0]
                sec_off  = e_lfanew + 24 + opt_size
                max_end  = 0
                for i in range(min(int(num_sec), 96)):
                    o = sec_off + i * 40
                    if o + 40 > len(chunk):
                        break
                    raw_size = struct.unpack_from("<I", chunk, o + 16)[0]
                    raw_ptr  = struct.unpack_from("<I", chunk, o + 20)[0]
                    max_end  = max(max_end, raw_ptr + raw_size)
                if max_end > 0:
                    return min(max_end, rem)
        if magic == b'\x7fELF' and len(chunk) >= 64:
            ei_class = chunk[4]
            endian   = "<" if chunk[5] == 1 else ">"
            if ei_class == 2 and len(chunk) >= 64:
                e_shoff     = struct.unpack_from(f"{endian}Q", chunk, 40)[0]
                e_shentsize = struct.unpack_from(f"{endian}H", chunk, 58)[0]
                e_shnum     = struct.unpack_from(f"{endian}H", chunk, 60)[0]
                end = e_shoff + e_shentsize * e_shnum
                if 0 < end <= rem:
                    return int(end)
            elif ei_class == 1 and len(chunk) >= 52:
                e_shoff     = struct.unpack_from(f"{endian}I", chunk, 32)[0]
                e_shentsize = struct.unpack_from(f"{endian}H", chunk, 46)[0]
                e_shnum     = struct.unpack_from(f"{endian}H", chunk, 48)[0]
                end = e_shoff + e_shentsize * e_shnum
                if 0 < end <= rem:
                    return int(end)
        if magic == b'PK\x03\x04':
            # Scan forward for EOCD; fall back to capped remainder
            eocd = chunk.rfind(b'PK\x05\x06')
            if eocd != -1 and eocd + 22 <= len(chunk):
                return eocd + 22
        if magic == b'%PDF':
            eof = chunk.find(b'%%EOF')
            if eof != -1:
                return min(eof + 5, rem)
        if magic.startswith(b'\x1f\x8b') and len(chunk) >= 10:
            # GZIP: decompress length unknown; cap later
            pass
    except Exception:
        pass
    return min(rem, configuration._CFG.max_carve_bytes)


def extract_carved_embeds(src_path: str, embeds: List[Dict],
                          out_dir: str) -> List[str]:
    """Write detected embeds to out_dir; returns list of written paths."""
    written: List[str] = []
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    size = os.path.getsize(src_path)
    # Cap full read for safety
    if size > 64 * 1024 * 1024:
        warn("Source > 64 MB — carving extract limited to first 64 MB.")
    with open(src_path, "rb") as f:
        data = f.read(min(size, 64 * 1024 * 1024))
    base = re.sub(r'[^\w\.\-]', '_', os.path.basename(src_path))[:40]
    for i, emb in enumerate(embeds):
        off = int(emb.get("offset_int", 0))
        if off <= 0 or off >= len(data):
            continue
        magic = bytes.fromhex(emb.get("magic", ""))
        est   = _estimate_carve_size(data, off, magic)
        est   = max(64, min(est, configuration._CFG.max_carve_bytes, len(data) - off))
        blob  = data[off:off + est]
        ext_map = {
            "ELF Executable": ".elf", "PE Executable": ".exe",
            "ZIP Archive": ".zip", "GZIP Data": ".gz",
            "PDF Document": ".pdf", "Java Class/Mach-O Fat": ".bin",
            "Mach-O 64-bit": ".macho", "7-Zip Archive": ".7z",
        }
        ext  = ext_map.get(emb.get("type", ""), ".bin")
        name = f"{base}_carve_{i:02d}_{off:08x}{ext}"
        dest = (out / name).resolve()
        if not str(dest).startswith(str(out) + os.sep) and dest != out:
            warn(f"Skipped unsafe carve path: {name}")
            continue
        with open(dest, "wb") as wf:
            wf.write(blob)
        written.append(str(dest))
        ok(f"Carved {emb.get('type','?')} @ {hex(off)} → {dest} ({_format_size(len(blob))})")
    return written


def hex_dump(data: bytes, base_offset: int = 0, width: int = 16) -> None:
    """Print a classic hex+ASCII dump."""
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        pad = "   " * (width - len(chunk))
        print("  " + color(f"{base_offset + i:08x}  ", C.DIM) +
              color(hexpart + pad, C.WHITE) + "  " +
              color(asc, C.CYAN))


def _save_markdown(report: Dict, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    name = report.get("target", {}).get("name", "file")
    safe = re.sub(r'[^\w\.\-]', '_', name)[:50]
    path = os.path.join(out_dir, f"obinwalk_{safe}_{ts_compact()}.md")
    t  = report.get("target", {})
    h  = report.get("hashes", {})
    en = report.get("entropy", {})
    ts = report.get("threat_score", {})
    lines = [
        f"# OBinwalk Forensic Report — {t.get('name','?')}",
        f"",
        f"**Tool:** OBinwalk v{report.get('version', __version__)}  ",
        f"**Started:** {report.get('started_at','—')}  ",
        f"**Completed:** {report.get('completed_at','—')}  ",
        f"",
        f"## Target",
        f"- Path: `{t.get('path','—')}`",
        f"- Size: {t.get('size_human','—')} ({t.get('size_bytes','—')} bytes)",
        f"",
        f"## Hashes",
        f"- MD5: `{h.get('md5','—')}`",
        f"- SHA1: `{h.get('sha1','—')}`",
        f"- SHA256: `{h.get('sha256','—')}`",
        f"- SHA512: `{h.get('sha512','—')}`",
        f"",
        f"## Threat Score",
        f"- **{ts.get('level','?')}** ({ts.get('total',0)} pts)",
    ]
    for reason, score in sorted(ts.get("breakdown", {}).items(), key=lambda x: -x[1]):
        lines.append(f"  - +{score}: {reason}")
    lines += [
        f"",
        f"## Entropy",
        f"- Global H = **{en.get('global','—')}** ({en.get('assessment','—')})",
        f"",
        f"## Signatures ({len(report.get('signatures',[]))})",
    ]
    for s in report.get("signatures", []):
        lines.append(f"- [{s['category']}] {s['description']} (hits={s['hit_count']})")
    if report.get("packers"):
        lines.append("")
        lines.append("## Packers")
        for p in report["packers"]:
            lines.append(f"- {p}")
    if report.get("yara_matches"):
        lines.append("")
        lines.append("## YARA Matches")
        for m in report["yara_matches"]:
            lines.append(f"- **{m['rule']}**: {m['description']}")
    if report.get("embedded_objects"):
        lines.append("")
        lines.append("## Embedded Objects")
        for e in report["embedded_objects"]:
            lines.append(f"- {e['type']} @ {e['offset']} (H={e['entropy']})")
    iocs = report.get("iocs", {})
    if any(iocs.values()):
        lines.append("")
        lines.append("## IOCs")
        for k, v in iocs.items():
            if v:
                lines.append(f"### {k} ({len(v)})")
                for item in v[:50]:
                    lines.append(f"- `{item}`")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return path
