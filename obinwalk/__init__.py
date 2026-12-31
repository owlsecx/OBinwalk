# OBinwalk — binary forensic analyzer (authorised forensic use only).
#
# Magic-signature identification, entropy, PE/ELF/Mach-O parsing, string & IOC
# extraction, polyglot detection, YARA-like rules, packer / anti-analysis
# detection, embedded-binary carving and a heuristic threat score — with an
# interactive menu and a scriptable CLI.
#
# Author  : khaled.s.haddad
# Website : owlsec.org

from .identity import __author__, __version__, __website__
__license__ = "GPL-3.0"
