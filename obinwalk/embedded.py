from __future__ import annotations

from typing import Dict, List, Set

from .byte_freq import shannon_entropy_bytes

def carve_embeds(data: bytes, max_embeds: int = 50) -> List[Dict]:
    embeds = []
    # Only carve the most common high-value types
    carve_sigs = [
        (b'\x7fELF',    "ELF Executable"),
        (b'MZ',         "PE Executable"),
        (b'PK\x03\x04', "ZIP Archive"),
        (b'\x1f\x8b',   "GZIP Data"),
        (b'%PDF',       "PDF Document"),
        (b'\xCA\xFE\xBA\xBE', "Java Class/Mach-O Fat"),
        (b'\xCF\xFA\xED\xFE', "Mach-O 64-bit"),
        (b'7z\xbc\xaf\x27\x1c', "7-Zip Archive"),
    ]
    seen_offsets: Set[int] = set()
    for sig, desc in carve_sigs:
        start = 0
        while len(embeds) < max_embeds:
            pos = data.find(sig, start)
            if pos == -1:
                break
            # Skip the very beginning (expected header)
            if pos > 4 and pos not in seen_offsets:
                seen_offsets.add(pos)
                sz  = len(data) - pos
                ent = shannon_entropy_bytes(data[pos:pos+min(4096, sz)])
                embeds.append({
                    "offset":      hex(pos),
                    "offset_int":  pos,
                    "type":        desc,
                    "magic":       sig.hex(),
                    "approx_size": sz,
                    "entropy":     round(ent, 4),
                })
            start = pos + 1
    embeds.sort(key=lambda x: x["offset_int"])
    return embeds[:max_embeds]
