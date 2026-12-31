from __future__ import annotations

import hashlib
import re

_RE_URL      = re.compile(r"\bhttps?://[^\s\"\'<>\x00-\x1f]{6,300}\b", re.I)


_RE_EMAIL    = re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")


_RE_IP       = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
                          r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")


_RE_DOMAIN   = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
                          r"\.)+(?:[a-zA-Z]{2,})\b")


_RE_WIN_PATH = re.compile(r"\b[A-Za-z]:\\[^\x00-\x1f\"\'<>]{3,260}\b")


_RE_UNX_PATH = re.compile(r"(?<![A-Za-z0-9])(?:/[A-Za-z0-9._\-]{1,64}){2,120}")


_RE_CVE      = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)


_RE_HASH_MD5 = re.compile(r"\b[0-9a-fA-F]{32}\b")


_RE_HASH_SHA1= re.compile(r"\b[0-9a-fA-F]{40}\b")


_RE_HASH_SHA256=re.compile(r"\b[0-9a-fA-F]{64}\b")


_RE_BTC_ADDR = re.compile(r"\b(?:1[a-km-zA-HJ-NP-Z1-9]{25,34}|3[a-km-zA-HJ-NP-Z1-9]{25,34}"
                          r"|bc1[a-zA-Z0-9]{11,71})\b")


_RE_MONERO   = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")


_RE_ONION    = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.I)


_RE_MUTEX    = re.compile(rb"(?:Global\\|Local\\)[A-Za-z0-9_\-]{4,64}")


_RE_REGISTRY = re.compile(rb"(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)"
                           rb"|HKLM|HKCU|HKCR)\\[^\x00\r\n]{4,260}")


_PRIVATE_IP  = re.compile(r"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|"
                           r"169\.254\.|0\.|255\.)")


_BOGON_IP    = re.compile(r"^(0\.0\.0\.|255\.255\.255\.|224\.|239\.|"
                           r"::1$|fe80:|fc00:|fd)")


def _looks_like_domain(s: str) -> bool:
    if not 4 <= len(s) <= 255:
        return False
    if s.startswith(".") or s.endswith(".") or " " in s:
        return False
    # Must have TLD with 2+ chars
    parts = s.split(".")
    if len(parts) < 2 or len(parts[-1]) < 2:
        return False
    return True


def _is_bogon_ip(ip: str) -> bool:
    return bool(_BOGON_IP.match(ip))


def real_btc_address(address: str) -> bool:
    """Old style addresses carry a checksum; random text does not pass it."""
    if address.startswith("bc1"):
        return bool(re.fullmatch(r"bc1[ac-hj-np-z02-9]{11,71}", address))
    number = 0
    for ch in address:
        number = number * 58 + "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".index(ch)
    if number >> 200:
        return False
    raw = number.to_bytes(25, "big")
    return hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]
