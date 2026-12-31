from __future__ import annotations

import re
from typing import List, Tuple

ANTI_ANALYSIS_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(rb"IsDebuggerPresent",        re.I), "Anti-Debug: IsDebuggerPresent"),
    (re.compile(rb"CheckRemoteDebuggerPresent",re.I),"Anti-Debug: CheckRemoteDebuggerPresent"),
    (re.compile(rb"NtQueryInformationProcess", re.I),"Anti-Debug: NtQueryInformationProcess"),
    (re.compile(rb"OutputDebugString",         re.I),"Anti-Debug: OutputDebugString"),
    (re.compile(rb"ZwSetInformationThread",    re.I),"Anti-Debug: ZwSetInformationThread"),
    (re.compile(rb"FindWindow",                re.I),"Anti-Debug: FindWindow (Sandbox/VM check)"),
    (re.compile(rb"GetTickCount",              re.I),"Anti-Debug: Timing check (GetTickCount)"),
    (re.compile(rb"QueryPerformanceCounter",   re.I),"Anti-Debug: Timing check (QPC)"),
    (re.compile(rb"CPUID",                     re.I),"Anti-VM: CPUID hypervisor detection"),
    (re.compile(rb"vmware",                    re.I),"Anti-VM: VMware detection string"),
    (re.compile(rb"VirtualBox",                re.I),"Anti-VM: VirtualBox detection"),
    (re.compile(rb"vboxguest",                 re.I),"Anti-VM: VirtualBox guest driver"),
    (re.compile(rb"sandbox",                   re.I),"Anti-Sandbox: Sandbox string"),
    (re.compile(rb"cuckoomon",                 re.I),"Anti-Sandbox: Cuckoo monitor"),
    (re.compile(rb"SbieDll",                   re.I),"Anti-Sandbox: Sandboxie DLL"),
    (re.compile(rb"wine_get_unix_file_name",   re.I),"Anti-VM: Wine detection"),
    (re.compile(rb"NtSetDebugFilterState",     re.I),"Anti-Debug: NtSetDebugFilterState"),
    (re.compile(rb"ObRegisterCallbacks",       re.I),"Kernel: ObRegisterCallbacks"),
    (re.compile(rb"PsSetCreateProcessNotifyRoutine", re.I), "Kernel: Process notify routine"),
]

# The C runtime and window code of ordinary programs use these: listed, not scored
COMMON_IN_PROGRAMS = {
    "Anti-Debug: IsDebuggerPresent", "Anti-Debug: OutputDebugString", "Anti-Debug: FindWindow (Sandbox/VM check)",
    "Anti-Debug: Timing check (GetTickCount)", "Anti-Debug: Timing check (QPC)", "Anti-VM: CPUID hypervisor detection",
}
