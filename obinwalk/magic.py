from __future__ import annotations

from typing import Dict, Tuple

SIGNATURES: Dict[bytes, Tuple[str, str, int]] = {
    # Executables
    b'\x7fELF':              ("Linux ELF Executable",              "EXEC",    0),
    b'MZ':                   ("Windows PE Executable",             "EXEC",    0),
    b'\xCA\xFE\xBA\xBE':    ("Java Class / Mach-O Fat Binary",    "EXEC",    0),
    b'\xCE\xFA\xED\xFE':    ("Mach-O 32-bit (little-endian)",     "EXEC",    0),
    b'\xCF\xFA\xED\xFE':    ("Mach-O 64-bit (little-endian)",     "EXEC",    0),
    b'\xBE\xBA\xFE\xCA':    ("Mach-O Fat Binary (little-endian)", "EXEC",    0),
    b'\xBF\xBA\xFE\xCA':    ("Mach-O Fat 64 (little-endian)",     "EXEC",    0),
    b'#!':                   ("Unix Shell Script",                  "SCRIPT",  0),
    # Archives
    b'PK\x03\x04':           ("ZIP Archive",                        "ARC",     0),
    b'PK\x05\x06':           ("ZIP Archive (empty)",                "ARC",     0),
    b'Rar!\x1a\x07\x00':    ("RAR Archive v4",                     "ARC",     0),
    b'Rar!\x1a\x07\x01':    ("RAR Archive v5",                     "ARC",     0),
    b'\x1f\x8b\x08':        ("GZIP Archive",                       "ARC",     0),
    b'\x42\x5a\x68':        ("BZIP2 Archive",                      "ARC",     0),
    b'\xfd\x37\x7a\x58\x5a\x00': ("XZ Archive",                   "ARC",     0),
    b'7z\xbc\xaf\x27\x1c':  ("7-Zip Archive",                     "ARC",     0),
    b'MSCF':                 ("Microsoft Cabinet",                  "ARC",     0),
    b'ISc(':                 ("InstallShield Cabinet",              "ARC",     0),
    b'\x60\xea':             ("ARJ Archive",                        "ARC",     0),
    b'ZOO ':                 ("ZOO Archive",                        "ARC",     0),
    b'\x1a\x0b':             ("ARC Archive",                        "ARC",     0),
    b'wOFF':                 ("WOFF Font",                          "FONT",    0),
    b'wOF2':                 ("WOFF2 Font",                         "FONT",    0),
    # Documents
    b'%PDF':                 ("PDF Document",                       "DOC",     0),
    b'\x25\x21':             ("PostScript Document",                "DOC",     0),
    b'\x7b\x5c\x72\x74\x66':("RTF Document",                      "DOC",     0),
    b'\xD0\xCF\x11\xE0':    ("MS Office OLE2 Document",            "DOC",     0),
    b'\x00\x01\x00\x00':    ("TrueType Font",                      "FONT",    0),
    b'<?xml':                ("XML Document",                       "DOC",     0),
    b'<!DOCTYPE':            ("HTML Document",                      "DOC",     0),
    b'<html':                ("HTML Document",                      "DOC",     0),
    b'PK\x03\x04\x14\x00\x06': ("DOCX/XLSX/PPTX (OOXML)",        "DOC",     0),
    # Images
    b'\xff\xd8\xff':         ("JPEG Image",                         "IMAGE",   0),
    b'\x89PNG\r\n\x1a\n':   ("PNG Image",                          "IMAGE",   0),
    b'GIF87a':               ("GIF Image (87a)",                    "IMAGE",   0),
    b'GIF89a':               ("GIF Image (89a)",                    "IMAGE",   0),
    b'\x42\x4d':             ("BMP Image",                          "IMAGE",   0),
    b'\x49\x49\x2a\x00':    ("TIFF (little-endian)",               "IMAGE",   0),
    b'\x4d\x4d\x00\x2a':    ("TIFF (big-endian)",                  "IMAGE",   0),
    b'\x38\x42\x50\x53':    ("Adobe Photoshop PSD",                "IMAGE",   0),
    b'\x00\x00\x00\x0cjP  ': ("JPEG 2000",                          "IMAGE",   0),
    b'RIFF':                 ("WebP / AVI / WAV (RIFF)",            "IMAGE",   0),
    b'WEBP':                 ("WebP Image",                         "IMAGE",   4),
    # Audio / Video
    b'\x1a\x45\xdf\xa3':    ("Matroska / MKV / WebM",              "MEDIA",   0),
    b'OggS':                 ("OGG Container / Vorbis",             "MEDIA",   0),
    b'\x49\x44\x33':        ("MP3 with ID3 Tag",                   "AUDIO",   0),
    b'\xff\xfb':             ("MP3 Audio Frame",                    "AUDIO",   0),
    b'\xff\xf3':             ("MP3 Audio Frame (v2.5)",             "AUDIO",   0),
    b'fLaC':                 ("FLAC Audio",                         "AUDIO",   0),
    b'\x00\x00\x00\x20ftyp':("MP4 / ISO Base Media",               "MEDIA",   0),
    b'FWS':                  ("SWF (Flash)",                        "SCRIPT",  0),
    b'CWS':                  ("SWF Compressed (Flash)",             "SCRIPT",  0),
    b'ZWS':                  ("SWF LZMA (Flash)",                   "SCRIPT",  0),
    # Databases
    b'SQLite format 3\x00':  ("SQLite3 Database",                   "DB",      0),
    b'\x37\x7f\x06\x82':    ("SQLite WAL File",                    "DB",      0),
    b'\x37\x7f\x06\x83':    ("SQLite WAL File",                    "DB",      0),
    # Certificates & Keys
    b'-----BEGIN':           ("PEM Certificate/Key",                "CERT",    0),
    b'\x30\x82':             ("DER Certificate (X.509)",            "CERT",    0),
    # Firmware & Misc
    b'ANDROID!':             ("Android Boot Image",                 "FIRM",    0),
    b'ANDROID BACKUP':       ("Android Backup",                     "FIRM",    0),
    b'\x45\x56\x46':        ("EnCase Evidence File (EWF)",         "FIRM",    0),
    b'QFI\xfb':              ("QEMU QCOW Image",                    "FIRM",    0),
    b'KDMV':                 ("VMware VMDK Descriptor",             "FIRM",    0),
    b'conectix':             ("VHD Disk Image",                     "FIRM",    0),
    b'Microsoft Hyper-V':    ("VHDX Disk Image",                    "FIRM",    0),
    # Crypto / modern compressors
    b'\x28\xb5\x2f\xfd':    ("Zstandard (ZSTD) Archive",           "ARC",     0),
    b'\x04\x22\x4d\x18':    ("LZ4 Archive",                        "ARC",     0),
    # Python / Bytecode
    b'\x55\r\r\n':           ("Python 3.8 Bytecode (.pyc)",        "SCRIPT",  0),
    b'\xa7\r\r\n':           ("Python 3.11 Bytecode",              "SCRIPT",  0),
    b'\x33\r\r\n':          ("Python 3.6 Bytecode",                "SCRIPT",  0),
    # Shellcode hints
    b'\xfc\xe8':             ("Possible x86 Shellcode Prologue",    "SHELL",   0),
    b'\x64\x8b\x64':        ("Possible FS:[0x64] Access",          "SHELL",   0),
    b'\x60\x89\xe5':        ("Possible pusha/push-ebp Shellcode",  "SHELL",   0),
}


_MAX_SIG_LEN = max(len(s) for s in SIGNATURES)
