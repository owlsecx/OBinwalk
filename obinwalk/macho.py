from __future__ import annotations

import struct
from typing import Dict, Optional

_MACHO_MAGIC = {
    0xFEEDFACE: ("32-bit", "big-endian"),
    0xCEFAEDFE: ("32-bit", "little-endian"),
    0xFEEDFACF: ("64-bit", "big-endian"),
    0xCFFAEDFE: ("64-bit", "little-endian"),
    0xCAFEBABE: ("Fat Binary", "—"),
}


_MACHO_FILETYPES = {
    1: "MH_OBJECT", 2: "MH_EXECUTE", 3: "MH_FVMLIB",
    4: "MH_CORE",   5: "MH_PRELOAD", 6: "MH_DYLIB",
    7: "MH_DYLINKER", 8: "MH_BUNDLE", 10: "MH_DSYM",
}


def parse_macho(header: bytes) -> Optional[Dict]:
    try:
        if len(header) < 8:
            return None
        magic = struct.unpack_from(">I", header, 0)[0]
        if magic not in _MACHO_MAGIC:
            magic = struct.unpack_from("<I", header, 0)[0]
        if magic not in _MACHO_MAGIC:
            return None
        bits, endian = _MACHO_MAGIC[magic]
        if bits == "Fat Binary":
            return {"type": "Mach-O Fat Binary", "bits": "Fat", "endian": "—"}
        fmt = ">" if "big" in endian else "<"
        (_, cputype, cpusubtype, filetype,
         ncmds, sizeofcmds, flags) = struct.unpack_from(f"{fmt}7I", header, 0)
        return {
            "type":        _MACHO_FILETYPES.get(filetype, hex(filetype)),
            "bits":        bits,
            "endian":      endian,
            "cputype":     hex(cputype),
            "cpusubtype":  hex(cpusubtype),
            "num_commands":ncmds,
            "flags":       hex(flags),
        }
    except Exception:
        return None
