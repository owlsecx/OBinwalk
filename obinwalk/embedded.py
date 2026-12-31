from __future__ import annotations

import mmap
import os
from typing import Any, Dict, List

from .byte_freq import shannon_entropy_bytes
from .extent import file_extent, find_files

# (first bytes, formats to follow, name, extension)
_CARVE_SIGS = [
    (b"\x7fELF",    ("elf",), "ELF Executable", ".elf"),
    (b"MZ",         ("pe",), "PE Executable", ".exe"),
    (b"PK\x03\x04", ("zip",), "ZIP Archive", ".zip"),
    (b"\x1f\x8b\x08", ("gzip",), "GZIP Data", ".gz"),
    (b"%PDF",       ("pdf",), "PDF Document", ".pdf"),
    (b"\xCA\xFE\xBA\xBE", ("class", "macho"), "Java Class/Mach-O Fat", ".bin"),
    (b"\xCF\xFA\xED\xFE", ("macho",), "Mach-O 64-bit", ".macho"),
    (b"7z\xbc\xaf\x27\x1c", ("7z",), "7-Zip Archive", ".7z"),
]
_PROGRAMS = {"ELF Executable", "PE Executable", "Java Class/Mach-O Fat", "Mach-O 64-bit"}

# formats that are compressed by nature: a high entropy says nothing about them
_PACKED = ("zip", "gzip", "bzip2", "xz", "7z", "rar", "jpeg", "png", "gif", "pdf", "mp3", "ogg", "webp", "mp4", "mkv")


def carve_embeds(path: str, max_embeds: int = 50) -> List[Dict[str, Any]]:
    """Files inside this file. The structure of each format proves the find and
    gives its size; the file itself (offset 0) is left out."""
    embeds: List[Dict[str, Any]] = []
    if not os.path.getsize(path):
        return embeds
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        for magic, kinds, name, ext in _CARVE_SIGS:
            found = 0
            for kind in kinds:
                for pos, size, whole in find_files(data, magic, kind):
                    if not pos or found >= max_embeds:
                        continue
                    found += 1
                    embeds.append({
                        "offset":      hex(pos),
                        "offset_int":  pos,
                        "type":        name,
                        "magic":       magic.hex(),
                        "ext":         ext,
                        "size":        size,
                        "state":       "complete" if whole else "cut or damaged",
                        "entropy":     round(shannon_entropy_bytes(data[pos:pos + min(4096, size)]), 4),
                    })
    embeds.sort(key=lambda x: x["offset_int"])
    return embeds[:max_embeds]


def embedded_programs(embeds: List[Dict[str, Any]]) -> int:
    return sum(e["type"] in _PROGRAMS and e["state"] == "complete" for e in embeds)


def own_format(path: str) -> Dict[str, Any]:
    """What the file itself is and what stands behind its end."""
    out: Dict[str, Any] = {"packed": False, "size": 0}
    if not os.path.getsize(path):
        return out
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        for kind in _PACKED + ("elf", "pe", "macho", "class"):
            found = file_extent(data, 0, kind)
            if found and found[1]:
                return {"packed": kind in _PACKED, "size": found[0]}
    return out
