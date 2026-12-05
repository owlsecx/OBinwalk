from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

@dataclass
class YaraRule:
    name:        str
    description: str
    strings:     List[bytes]
    condition:   str          # "any" or "all" or "N of M"
    threat:      int          # score contribution
    tags:        List[str]    = field(default_factory=list)

    def match(self, data: bytes) -> bool:
        hits = sum(1 for s in self.strings if s in data)
        if self.condition == "all":
            return hits == len(self.strings)
        if self.condition == "any":
            return hits >= 1
        # "N of M" → parse int
        try:
            n = int(self.condition.split()[0])
            return hits >= n
        except Exception:
            return False


BUILTIN_YARA_RULES: List[YaraRule] = [
    YaraRule(
        name        = "Ransomware_Indicator",
        description = "Typical ransomware behavior patterns",
        strings     = [b"YOUR FILES", b"encrypted", b"bitcoin", b"ransom",
                       b".onion", b"decrypt", b"README"],
        condition   = "3",
        threat      = 40,
        tags        = ["ransomware", "encryption"],
    ),
    YaraRule(
        name        = "Mimikatz_Strings",
        description = "Mimikatz credential dumper artifacts",
        strings     = [b"mimikatz", b"sekurlsa", b"lsadump", b"kerberos",
                       b"WDigest", b"SamSS"],
        condition   = "2",
        threat      = 45,
        tags        = ["credential", "mimikatz"],
    ),
    YaraRule(
        name        = "Metasploit_Payload",
        description = "Metasploit Meterpreter / reverse shell indicators",
        strings     = [b"meterpreter", b"MSFPAYLOAD", b"ReflectiveDll",
                       b"MSF_PAYLOAD", b"Metasploit"],
        condition   = "any",
        threat      = 45,
        tags        = ["metasploit", "c2"],
    ),
    YaraRule(
        name        = "CobaltStrike_Beacon",
        description = "CobaltStrike beacon patterns",
        strings     = [b"beacon.dll", b"ReflectiveLoader", b"cobaltstrike",
                       b"CDN_BEACON", b"pipe_name"],
        condition   = "2",
        threat      = 50,
        tags        = ["cobaltstrike", "beacon"],
    ),
    YaraRule(
        name        = "PowerShell_Download_Cradle",
        description = "PowerShell download/execute cradle",
        strings     = [b"IEX", b"DownloadString", b"Net.WebClient",
                       b"Invoke-Expression", b"bypass", b"EncodedCommand"],
        condition   = "3",
        threat      = 30,
        tags        = ["powershell", "dropper"],
    ),
    YaraRule(
        name        = "Base64_Shellcode",
        description = "Base64-encoded shellcode-like blob",
        strings     = [b"TVqQ",    # MZ in base64
                       b"TVoA",
                       b"AAAAAA",
                       b"4444444"],
        condition   = "any",
        threat      = 20,
        tags        = ["obfuscation", "shellcode"],
    ),
    YaraRule(
        name        = "Keylogger_Artifact",
        description = "Keylogger behavioral patterns",
        strings     = [b"GetAsyncKeyState", b"GetKeyboardState",
                       b"SetWindowsHookEx", b"keylog", b"keystroke"],
        condition   = "2",
        threat      = 35,
        tags        = ["keylogger", "spyware"],
    ),
    YaraRule(
        name        = "Rootkit_Artifact",
        description = "Kernel-level rootkit indicators",
        strings     = [b"\\Device\\PhysicalMemory", b"ZwLoadDriver",
                       b"NtLoadDriver", b"IoCreateDevice", b"DKOM"],
        condition   = "any",
        threat      = 50,
        tags        = ["rootkit", "kernel"],
    ),
    YaraRule(
        name        = "Webshell_PHP",
        description = "PHP webshell patterns",
        strings     = [b"eval(base64_decode", b"system($_GET",
                       b"exec($_POST", b"passthru", b"<?php"],
        condition   = "2",
        threat      = 35,
        tags        = ["webshell", "php"],
    ),
    YaraRule(
        name        = "Suspicious_Registry_Keys",
        description = "Common malware persistence registry keys",
        strings     = [b"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                       b"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                       b"SYSTEM\\CurrentControlSet\\Services"],
        condition   = "any",
        threat      = 20,
        tags        = ["persistence", "registry"],
    ),
]
