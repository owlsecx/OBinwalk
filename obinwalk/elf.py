from __future__ import annotations

import struct
from typing import Dict, Optional

_ELF_TYPES = {1: "REL (relocatable)", 2: "EXEC (executable)",
              3: "DYN (shared object)", 4: "CORE"}


_ELF_MACHINES = {
    2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC",
    21: "PowerPC64", 40: "ARM", 50: "IA-64",
    62: "x86-64", 183: "AArch64", 243: "RISC-V",
}


_ELF_OS_ABI = {
    0: "System V / UNIX", 1: "HP-UX", 2: "NetBSD", 3: "Linux",
    6: "Solaris", 7: "AIX", 8: "IRIX", 9: "FreeBSD",
    12: "OpenBSD", 64: "ARM EABI", 97: "ARM",
}


def parse_elf(header: bytes) -> Optional[Dict]:
    try:
        if len(header) < 64 or header[:4] != b"\x7fELF":
            return None
        ei_class    = header[4]   # 1=32, 2=64
        ei_data     = header[5]   # 1=LE, 2=BE
        ei_version  = header[6]
        ei_osabi    = header[7]
        endian      = "<" if ei_data == 1 else ">"
        bits        = 64 if ei_class == 2 else 32

        if bits == 64:
            fmt = f"{endian}HHIQQQIHHHHHH"
            sz  = struct.calcsize(fmt)
            if len(header) < 16 + sz:
                return None
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
             e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize,
             e_shnum, e_shstrndx) = struct.unpack_from(fmt, header, 16)
        else:
            fmt = f"{endian}HHIIIIIHHHHHH"
            sz  = struct.calcsize(fmt)
            if len(header) < 16 + sz:
                return None
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
             e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize,
             e_shnum, e_shstrndx) = struct.unpack_from(fmt, header, 16)

        return {
            "bits":           bits,
            "endian":         "little-endian" if ei_data == 1 else "big-endian",
            "type":           _ELF_TYPES.get(e_type, hex(e_type)),
            "machine":        _ELF_MACHINES.get(e_machine, hex(e_machine)),
            "os_abi":         _ELF_OS_ABI.get(ei_osabi, hex(ei_osabi)),
            "entry_point":    hex(e_entry),
            "flags":          hex(e_flags),
            "program_headers":int(e_phnum),
            "section_headers":int(e_shnum),
            "version":        ei_version,
        }
    except Exception:
        return None
