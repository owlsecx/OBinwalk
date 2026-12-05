from __future__ import annotations

from typing import Dict

_MACHINE_NAMES: Dict[int, str] = {
    0x0000: "Unknown",
    0x014c: "x86 (i386)",
    0x0162: "MIPS R3000",
    0x0166: "MIPS R4000",
    0x0169: "MIPS R10000",
    0x0184: "DEC Alpha AXP",
    0x01a2: "Hitachi SH3",
    0x01a4: "Hitachi SH3-DSP",
    0x01a8: "Hitachi SH4",
    0x01c0: "ARM (little-endian)",
    0x01c2: "ARM Thumb",
    0x01c4: "ARM Thumb-2",
    0x01d3: "Matsushita AM33",
    0x01f0: "PowerPC (little-endian)",
    0x01f1: "PowerPC FPU",
    0x0200: "Intel Itanium (IA-64)",
    0x0266: "MIPS16",
    0x0366: "MIPS FPU",
    0x0466: "MIPS FPU16",
    0x5032: "RISC-V 32-bit",
    0x5064: "RISC-V 64-bit",
    0x5128: "RISC-V 128-bit",
    0x8664: "x86-64 (AMD64)",
    0x9041: "Mitsubishi M32R (little-endian)",
    0xaa64: "ARM64 (AArch64)",
    0xebc:  "EFI Byte Code",
}


_PE_CHARACTERISTICS: Dict[int, str] = {
    0x0001: "RELOCS_STRIPPED",
    0x0002: "EXECUTABLE_IMAGE",
    0x0004: "LINE_NUMS_STRIPPED",
    0x0008: "LOCAL_SYMS_STRIPPED",
    0x0020: "LARGE_ADDRESS_AWARE",
    0x0100: "32BIT_MACHINE",
    0x0200: "DEBUG_STRIPPED",
    0x0400: "REMOVABLE_RUN_FROM_SWAP",
    0x0800: "NET_RUN_FROM_SWAP",
    0x1000: "SYSTEM",
    0x2000: "DLL",
    0x4000: "UP_SYSTEM_ONLY",
    0x8000: "BYTES_REVERSED_HI",
}


_PE_SUBSYSTEMS: Dict[int, str] = {
    0:  "Unknown",
    1:  "Native",
    2:  "Windows GUI",
    3:  "Windows Console (CUI)",
    5:  "OS/2 Console",
    7:  "POSIX Console",
    9:  "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Boot Application",
}
