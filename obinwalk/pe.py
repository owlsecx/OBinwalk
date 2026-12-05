from __future__ import annotations

import datetime
import struct
from typing import Dict, List, Optional

from .arch_table import _MACHINE_NAMES, _PE_CHARACTERISTICS, _PE_SUBSYSTEMS
from .byte_freq import SafeCounter

def parse_pe(header: bytes) -> Optional[Dict]:
    try:
        if len(header) < 0x100 or header[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
        if e_lfanew <= 0 or e_lfanew + 24 > len(header):
            return None
        if header[e_lfanew:e_lfanew+4] != b"PE\x00\x00":
            return None

        coff_off = e_lfanew + 4
        if coff_off + 20 > len(header):
            return None
        machine, num_sec, ts, _, _, opt_size, chars = struct.unpack_from(
            "<HHIIIHH", header, coff_off)

        opt_off    = coff_off + 20
        opt_magic  = struct.unpack_from("<H", header, opt_off)[0] if opt_off + 2 <= len(header) else 0
        is_pe32p   = opt_magic == 0x20b
        arch_str   = "PE32+" if is_pe32p else "PE32"

        # Optional header fields (offsets relative to opt_off; PE/COFF layout)
        entry_point     = 0
        image_base      = 0
        subsystem       = 0
        dll_chars       = 0
        size_of_image   = 0
        checksum        = 0
        stack_reserve   = 0
        heap_reserve    = 0
        num_data_dirs   = 0

        if opt_size >= 28 and opt_off + opt_size <= len(header):
            try:
                # AddressOfEntryPoint @ +16 (both PE32 / PE32+)
                entry_point = struct.unpack_from("<I", header, opt_off + 16)[0]
                if not is_pe32p:
                    # PE32: ImageBase@28 SizeOfImage@56 CheckSum@64
                    # Subsystem@68 DllChars@70 StackReserve@72 HeapReserve@80 NumDD@92
                    if opt_size >= 96:
                        image_base    = struct.unpack_from("<I", header, opt_off + 28)[0]
                        size_of_image = struct.unpack_from("<I", header, opt_off + 56)[0]
                        checksum      = struct.unpack_from("<I", header, opt_off + 64)[0]
                        subsystem     = struct.unpack_from("<H", header, opt_off + 68)[0]
                        dll_chars     = struct.unpack_from("<H", header, opt_off + 70)[0]
                        stack_reserve = struct.unpack_from("<I", header, opt_off + 72)[0]
                        heap_reserve  = struct.unpack_from("<I", header, opt_off + 80)[0]
                        num_data_dirs = struct.unpack_from("<I", header, opt_off + 92)[0]
                else:
                    # PE32+: ImageBase@24 (Q) SizeOfImage@56 CheckSum@64
                    # Subsystem@68 DllChars@70 StackReserve@72 (Q) HeapReserve@88 (Q) NumDD@108
                    if opt_size >= 112:
                        image_base    = struct.unpack_from("<Q", header, opt_off + 24)[0]
                        size_of_image = struct.unpack_from("<I", header, opt_off + 56)[0]
                        checksum      = struct.unpack_from("<I", header, opt_off + 64)[0]
                        subsystem     = struct.unpack_from("<H", header, opt_off + 68)[0]
                        dll_chars     = struct.unpack_from("<H", header, opt_off + 70)[0]
                        stack_reserve = struct.unpack_from("<Q", header, opt_off + 72)[0]
                        heap_reserve  = struct.unpack_from("<Q", header, opt_off + 88)[0]
                        num_data_dirs = struct.unpack_from("<I", header, opt_off + 108)[0]
            except struct.error:
                pass

        # Parse characteristics flags
        char_flags = [v for k, v in _PE_CHARACTERISTICS.items() if chars & k]

        # Sections
        sec_off  = opt_off + opt_size
        sections = []
        for i in range(min(int(num_sec), 96)):
            o = sec_off + i * 40
            if o + 40 > len(header):
                break
            try:
                name_raw = header[o:o+8]
                name     = name_raw.split(b"\x00")[0].decode("ascii", errors="replace")
                vsize, vaddr, raw_size, raw_ptr, _, _, nreloc, nline, chars_sec = \
                    struct.unpack_from("<IIIIIIHHI", header, o+8)
                _ = (nreloc, nline)  # reserved for future use
                sec_flags = []
                if chars_sec & 0x00000020: sec_flags.append("CODE")
                if chars_sec & 0x00000040: sec_flags.append("IDATA")
                if chars_sec & 0x00000080: sec_flags.append("UDATA")
                if chars_sec & 0x20000000: sec_flags.append("EXECUTE")
                if chars_sec & 0x40000000: sec_flags.append("READ")
                if chars_sec & 0x80000000: sec_flags.append("WRITE")
                sections.append({
                    "name":            name,
                    "virtual_size":    vsize,
                    "virtual_address": hex(vaddr),
                    "raw_size":        raw_size,
                    "raw_ptr":         raw_ptr,
                    "flags":           sec_flags,
                })
            except struct.error:
                break

        # Rich header detection (anti-tamper / compiler fingerprint)
        rich_present = b"Rich" in header[0x80:e_lfanew] if e_lfanew > 0x80 else False

        return {
            "arch":              arch_str,
            "machine":           _MACHINE_NAMES.get(machine, hex(machine)),
            "machine_code":      hex(machine),
            "num_sections":      int(num_sec),
            "timestamp":         int(ts),
            "timestamp_dt":      (datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
                                  .strftime("%Y-%m-%d %H:%M:%S UTC")
                                  if 0 < ts < 0xFFFFFFFF else "invalid"),
            "optional_magic":    hex(opt_magic),
            "entry_point":       hex(entry_point),
            "image_base":        hex(image_base),
            "subsystem":         _PE_SUBSYSTEMS.get(subsystem, hex(subsystem)),
            "subsystem_code":    subsystem,
            "dll_characteristics": hex(dll_chars),
            "size_of_image":     size_of_image,
            "checksum":          hex(checksum),
            "stack_reserve":     stack_reserve,
            "heap_reserve":      heap_reserve,
            "characteristics":   char_flags,
            "is_dll":            bool(chars & 0x2000),
            "is_exe":            bool(chars & 0x0002),
            "rich_header":       rich_present,
            "num_data_dirs":     num_data_dirs,
            "sections":          sections,
        }
    except Exception:
        return None


def pe_section_entropy(path: str, sections: List[Dict]) -> List[Dict]:
    results = []
    try:
        with open(path, "rb") as f:
            for s in sections[:96]:
                raw_ptr  = int(s.get("raw_ptr",  0) or 0)
                raw_size = int(s.get("raw_size", 0) or 0)
                if raw_ptr <= 0 or raw_size <= 0:
                    continue
                cap = min(raw_size, 4 * 1024 * 1024)
                f.seek(raw_ptr)
                data = f.read(cap)
                if not data:
                    continue
                sc  = SafeCounter()
                sc.update(data)
                ent = sc.entropy()
                results.append({
                    "name":      s["name"],
                    "raw_ptr":   hex(raw_ptr),
                    "raw_size":  raw_size,
                    "entropy":   round(ent, 5),
                    "packed":    ent >= 7.2,
                    "flags":     s.get("flags", []),
                })
    except Exception:
        pass
    return sorted(results, key=lambda x: x["entropy"], reverse=True)
