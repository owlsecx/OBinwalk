from __future__ import annotations

from . import configuration

import os
import re
from pathlib import Path
from typing import Dict, List

from .identity import __version__

from .helpers import _format_size, ok, ts_compact
from .terminal_colors import C, color

def extract_carved_embeds(src_path: str, embeds: List[Dict],
                          out_dir: str) -> List[str]:
    """Write detected embeds to out_dir; returns list of written paths."""
    written: List[str] = []
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    cap  = configuration._CFG.max_carve_bytes
    base = re.sub(r'[^\w\.\-]', '_', os.path.basename(src_path))[:40]
    with open(src_path, "rb") as src:
        for i, emb in enumerate(embeds):
            src.seek(emb["offset_int"])
            blob = src.read(min(emb["size"], cap))
            dest = out / f"{base}_carve_{i:02d}_{emb['offset_int']:08x}{emb['ext']}"
            dest.write_bytes(blob)
            written.append(str(dest))
            state = emb["state"] if emb["size"] <= cap else f"cut at the limit of {_format_size(cap)}"
            ok(f"Carved {emb['type']} @ {emb['offset']} → {dest} ({_format_size(len(blob))}, {state})")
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
            lines.append(f"- {e['type']} @ {e['offset']} ({e['size']} bytes, {e['state']}, H={e['entropy']})")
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
