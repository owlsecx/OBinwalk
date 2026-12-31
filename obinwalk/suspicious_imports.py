from __future__ import annotations

from typing import List, Tuple

SUSPICIOUS_IMPORTS: List[Tuple[bytes, str, int]] = [
    # (pattern, description, threat_score_add)
    (b"CreateRemoteThread",      "Process Injection",          15),
    (b"WriteProcessMemory",      "Process Memory Write",       15),
    (b"VirtualAllocEx",          "Remote Memory Allocation",   12),
    (b"NtUnmapViewOfSection",    "Process Hollowing",          20),
    (b"SetWindowsHookEx",        "Keylogger/Hook",             15),
    (b"GetAsyncKeyState",        "Keylogger",                  12),
    (b"RegSetValueEx",           "Registry Write",              8),
    (b"RegOpenKeyEx",            "Registry Read",               5),
    (b"InternetOpenUrl",         "Network: HTTP Open",         10),
    (b"WinHttpOpen",             "Network: WinHTTP",           10),
    (b"WSAStartup",              "Network: Socket Init",        8),
    (b"socket",                  "Network: Raw Socket",         8),
    (b"connect",                 "Network: TCP Connect",        8),
    (b"ShellExecute",            "Code Execution",             10),
    (b"WinExec",                 "Code Execution",             12),
    (b"CreateService",           "Service Creation",           12),
    (b"OpenSCManager",           "Service Control",            10),
    (b"CryptEncrypt",            "Crypto: Encryption",         10),
    (b"CryptDecrypt",            "Crypto: Decryption",         10),
    (b"CryptGenKey",             "Crypto: Key Generation",      8),
    (b"BCryptEncrypt",           "Crypto: BCrypt Encryption",  10),
    (b"DeleteFile",              "File Deletion",               8),
    (b"MoveFileEx",              "File Operations",             6),
    (b"FindFirstFile",           "Directory Enumeration",       5),
    (b"EnumProcesses",           "Process Enumeration",         8),
    (b"TerminateProcess",        "Process Termination",         8),
    (b"AdjustTokenPrivileges",   "Privilege Escalation",       15),
    (b"OpenProcessToken",        "Token Manipulation",         12),
    (b"ImpersonateLoggedOnUser", "Token Impersonation",        15),
    (b"LsaLogonUser",            "Auth Bypass Attempt",        15),
]


def imported(name: bytes, data: bytes, windows: bool) -> bool:
    """A Windows API name counts in a Windows program (it may end in A or W); a plain
    word like "connect" only as a whole name, not inside a sentence."""
    if name in (b"socket", b"connect"):
        return b"\0" + name + b"\0" in data
    return windows and any(name + end in data for end in (b"\0", b"A\0", b"W\0", b"Ex\0", b"ExA\0", b"ExW\0"))
