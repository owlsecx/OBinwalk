from __future__ import annotations

from .embedded import own_format
from .embedded import embedded_programs
import hashlib
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .identity import __author__, __version__, __website__
from .anti_analysis import ANTI_ANALYSIS_PATTERNS, COMMON_IN_PROGRAMS
from .configuration import OBinwalkConfig
from .elf import parse_elf
from .embedded import carve_embeds
from .helpers import _format_size, now_str
from .ioc_helper import _RE_BTC_ADDR, _RE_CVE, _RE_DOMAIN, _RE_EMAIL, _RE_HASH_MD5, _RE_HASH_SHA1, _RE_HASH_SHA256, _RE_IP, _RE_MUTEX, _RE_ONION, _RE_REGISTRY, _RE_UNX_PATH, _RE_URL, _RE_WIN_PATH, _is_bogon_ip, _looks_like_domain, real_btc_address
from .packers import PACKER_SIGNATURES
from .macho import parse_macho
from .magic import SIGNATURES, _MAX_SIG_LEN
from .pe import parse_pe, pe_section_entropy
from .byte_freq import SafeCounter, shannon_entropy_bytes
from .suspicious_imports import SUSPICIOUS_IMPORTS, imported
from .threat_score import ThreatScore
from .yara_like_rules import BUILTIN_YARA_RULES

class ForensicEngine:

    def __init__(self, cfg: OBinwalkConfig,
                 log_cb: Optional[Callable] = None,
                 progress_cb: Optional[Callable] = None):
        self.cfg        = cfg
        self._log_cb    = log_cb    or (lambda msg, lvl="": None)
        self._prog_cb   = progress_cb or (lambda v: None)
        self.stop_flag  = threading.Event()

    def log(self, msg: str, level: str = "info"):
        self._log_cb(msg, level)

    def stop(self):
        self.stop_flag.set()

    # ── Main analysis entry point ────────────────────────────
    def analyze(self, path: str) -> Dict:
        cfg            = self.cfg
        self.stop_flag.clear()

        # Hash objects
        md5h   = hashlib.md5()
        sha1h  = hashlib.sha1()
        sha256h= hashlib.sha256()
        sha512h= hashlib.sha512()

        counter        = SafeCounter()
        sig_offsets:   Dict[bytes, List[int]] = {}
        entropy_zones: List[Dict]             = []
        strings_seen:  Set[str]               = set()
        strings_sample:List[str]              = []
        iocs: Dict[str, Any] = {
            "urls":      set(),
            "ips":       set(),
            "domains":   set(),
            "emails":    set(),
            "paths":     set(),
            "cves":      set(),
            "btc":       set(),
            "onion":     set(),
            "hashes_md5":   set(),
            "hashes_sha1":  set(),
            "hashes_sha256":set(),
            "mutex":     set(),
            "registry":  set(),
        }
        ent_buf    = b""
        tail_ascii = b""
        tail_utf16 = b""
        packer_hits:      List[str] = []
        anti_analysis:    List[str] = []
        import_indicators:List[Dict]= []
        yara_matches:     List[Dict]= []
        threat             = ThreatScore()

        size     = os.path.getsize(path)
        name     = os.path.basename(path)
        started  = now_str()
        ext      = Path(path).suffix.lower()

        self.log(f"[*] TARGET : {name}  ({_format_size(size)})", "header")

        # ── Read extended header (up to 2 MB) ───────────────
        header_sz   = min(cfg.header_read_size, size)
        with open(path, "rb") as f:
            header_bytes = f.read(header_sz)

        elf_info   = parse_elf(header_bytes)
        pe_info    = parse_pe(header_bytes)
        macho_info = parse_macho(header_bytes)

        if pe_info:
            self.log(f"[FORMAT] PE — arch={pe_info['arch']}  "
                     f"sections={pe_info['num_sections']}  "
                     f"compiled={pe_info['timestamp_dt']}", "header")
            if pe_info.get("is_dll"):
                self.log("[FORMAT] PE file is a DLL", "sig")
            if pe_info.get("rich_header"):
                self.log("[FORMAT] Rich header present (compiler fingerprint)", "sig")
        if elf_info:
            self.log(f"[FORMAT] ELF {elf_info['bits']}-bit  "
                     f"{elf_info['type']}  machine={elf_info['machine']}", "header")
        if macho_info:
            self.log(f"[FORMAT] Mach-O {macho_info.get('bits','?')}-bit  "
                     f"{macho_info.get('type','?')}", "header")

        # Signature scan on header
        self._sig_scan(header_bytes, 0, sig_offsets, cfg.max_hits_per_sig)

        # Packer detection on header
        for patt, pdesc in PACKER_SIGNATURES:
            if patt in header_bytes:
                packer_hits.append(pdesc)
                self.log(f"[PACKER] {pdesc}", "alert")

        # Anti-analysis detection
        if cfg.enable_anti_analysis:
            for patt, adesc in ANTI_ANALYSIS_PATTERNS:
                if patt.search(header_bytes):
                    anti_analysis.append(adesc)
                    self.log(f"[ANTI-ANALYSIS] {adesc}", "alert")

        # Import indicators
        if cfg.enable_import_scan:
            for imp_pat, imp_desc, imp_score in SUSPICIOUS_IMPORTS:
                if imported(imp_pat, header_bytes, bool(pe_info)):
                    import_indicators.append({"import": imp_pat.decode("ascii", errors="replace"),
                                              "description": imp_desc,
                                              "threat_score": imp_score})
                    threat.add(f"Import:{imp_desc}", imp_score)

        # ── Streaming pass ───────────────────────────────────
        processed  = 0
        prev_tail  = b""
        ioc_tail   = b""
        self._ent_next = 0
        last_prog  = 0.0
        last_status= time.time()

        with open(path, "rb") as f:
            while not self.stop_flag.is_set():
                chunk = f.read(cfg.chunk_size)
                if not chunk:
                    break

                md5h.update(chunk)
                sha1h.update(chunk)
                sha256h.update(chunk)
                sha512h.update(chunk)
                counter.update(chunk)

                # Sliding window for signature scan across boundaries
                window        = prev_tail + chunk
                window_offset = processed - len(prev_tail)
                self._sig_scan(window, window_offset, sig_offsets, cfg.max_hits_per_sig)
                prev_tail = window[-(max(_MAX_SIG_LEN - 1, 1)):]

                # Local entropy zones
                ent_buf = self._local_entropy(
                    chunk, processed, ent_buf, entropy_zones, cfg)

                # Strings
                tail_ascii, tail_utf16 = self._extract_strings(
                    chunk, tail_ascii, tail_utf16,
                    strings_seen, strings_sample, cfg.max_strings_sample,
                    cfg.min_string_len)

                # IOC extraction
                ioc_tail = self._extract_iocs(ioc_tail + chunk, iocs, len(chunk) == cfg.chunk_size)

                # Packer scan streaming (limited to first 512 KB to avoid redundancy)
                if processed < 524288:
                    for patt, pdesc in PACKER_SIGNATURES:
                        if patt in chunk and pdesc not in packer_hits:
                            packer_hits.append(pdesc)

                processed += len(chunk)
                pct = min(99.9, processed / size * 100) if size else 100.0
                if pct - last_prog >= 0.5:
                    self._prog_cb(pct)
                    last_prog = pct
                if time.time() - last_status >= 2.0:
                    self.log(f"  {_format_size(processed)} / {_format_size(size)}", "status")
                    last_status = time.time()

        self._prog_cb(100.0)

        if self.stop_flag.is_set():
            self.log("[!] Scan stopped by user", "warn")

        # ── Full-data YARA pass (first 8 MB) ────────────────
        if cfg.enable_yara_rules:
            yara_sample = header_bytes  # already up to 2 MB
            if size <= 8 * 1024 * 1024:
                with open(path, "rb") as f:
                    yara_sample = f.read(8 * 1024 * 1024)
            for rule in BUILTIN_YARA_RULES:
                if rule.match(yara_sample):
                    yara_matches.append({
                        "rule":        rule.name,
                        "description": rule.description,
                        "tags":        rule.tags,
                        "threat_score":rule.threat,
                    })
                    threat.add(f"YARA:{rule.name}", rule.threat)
                    self.log(f"[YARA] MATCH: {rule.name} — {rule.description}", "alert")

        # ── Binary carving ───────────────────────────────────
        embeds: List[Dict] = []
        if cfg.enable_carving:
            embeds = carve_embeds(path, cfg.max_carve_embeds)
            if embeds:
                self.log(f"[CARVE] {len(embeds)} embedded object(s) detected", "alert")
            if embedded_programs(embeds):
                threat.add("Embedded binaries", min(embedded_programs(embeds) * 5, 20))

        # ── Global entropy ───────────────────────────────────
        entropy    = counter.entropy()
        ent_level  = ("high"     if entropy > 7.5 else
                      "moderate" if entropy > 6.5 else
                      "low"      if entropy > 4.0 else "very_low")

        self.log(f"[ENTROPY] Global H = {entropy:.4f}  → {ent_level.upper()}", "header")
        own = own_format(path)
        if own["packed"]:
            self.log("The format is compressed by nature — entropy is not scored", "info")
        elif ent_level == "high":
            threat.add("High entropy (encrypted/packed)", 20)
            self.log("High entropy — likely ENCRYPTED or PACKED!", "alert")
        elif ent_level == "moderate":
            threat.add("Moderate entropy", 8)

        # ── Polyglot detection ───────────────────────────────
        poly = self._polyglot(embeds, own["size"])
        if poly["possible_polyglot"]:
            threat.add("Another file behind the end", 15)
            self.log(f"Another file stands behind the end of this one: "
                     f"{list(poly['categories'].keys())}", "alert")

        # ── PE section entropy ───────────────────────────────
        pe_sec_ent: List[Dict] = []
        if pe_info and pe_info.get("sections"):
            pe_sec_ent = pe_section_entropy(path, pe_info["sections"])
            packed_secs = sum(1 for s in pe_sec_ent if s.get("packed"))
            if packed_secs:
                threat.add(f"{packed_secs} packed PE section(s)", packed_secs * 8)

        # ── Packer / anti-analysis threat scoring ────────────
        if packer_hits:
            threat.add("Packer detected", min(len(packer_hits) * 10, 30))
        if anti_analysis:
            scored = [a for a in anti_analysis if a not in COMMON_IN_PROGRAMS]
            if scored and (pe_info or elf_info or macho_info):
                threat.add("Anti-analysis techniques", min(len(scored) * 8, 30))

        # ── IOC scoring ──────────────────────────────────────
        if iocs["onion"]:
            threat.add("Tor .onion address", 15)
        if iocs["btc"]:
            threat.add("Bitcoin address", 10)
        if len(iocs["ips"]) > 20:
            threat.add("Large number of IP addresses", 10)

        # ── Signature summary ────────────────────────────────
        sig_list = []
        for sig, (desc, cat, _) in SIGNATURES.items():
            if sig in sig_offsets:
                sig_list.append({
                    "description": desc,
                    "category":    cat,
                    "magic_hex":   sig.hex(),
                    "hit_count":   len(sig_offsets[sig]),
                    "hits":        [hex(x) for x in sorted(sig_offsets[sig])[:20]],
                })

        entropy_zones.sort(key=lambda z: z["entropy"], reverse=True)

        # ── Build final report ───────────────────────────────
        report = {
            "tool":           "OBinwalk",
            "version":        __version__,
            "developer":      __author__,
            "website":        __website__,
            "started_at":     started,
            "completed_at":   now_str(),
            "stopped":        self.stop_flag.is_set(),
            "target": {
                "path":       os.path.abspath(path),
                "name":       name,
                "extension":  ext,
                "size_bytes": size,
                "size_human": _format_size(size),
            },
            "hashes": {
                "md5":    md5h.hexdigest(),
                "sha1":   sha1h.hexdigest(),
                "sha256": sha256h.hexdigest(),
                "sha512": sha512h.hexdigest(),
            },
            "format": {
                "elf":   elf_info,
                "pe":    pe_info,
                "macho": macho_info,
            },
            "entropy": {
                "global":     round(entropy, 6),
                "assessment": ent_level,
            },
            "entropy_zones": [
                {"offset": hex(z["offset"]), "entropy": z["entropy"],
                 "size": z["size"]}
                for z in entropy_zones[:cfg.ent_max_zones]
            ],
            "pe_section_entropy":  pe_sec_ent[:50],
            "signatures":          sig_list,
            "polyglot":            poly,
            "packers":             packer_hits,
            "anti_analysis":       anti_analysis,
            "suspicious_imports":  import_indicators,
            "yara_matches":        yara_matches,
            "embedded_objects":    embeds,
            "threat_score": {
                "total":     threat.total,
                "level":     threat.level,
                "breakdown": threat.breakdown,
            },
            "strings_sample": strings_sample[:cfg.max_strings_sample],
            "iocs": {
                k: sorted(v)[:500] for k, v in iocs.items()
            },
        }
        return report

    # ── Signature scan (sliding window) ─────────────────────
    def _sig_scan(self, data: bytes, base: int,
                  sig_offsets: Dict, max_hits: int):
        for sig, (desc, _, _) in SIGNATURES.items():
            existing = sig_offsets.get(sig)
            if existing is not None and len(existing) >= max_hits:
                continue
            start = 0
            while True:
                pos = data.find(sig, start)
                if pos == -1:
                    break
                abs_off = base + pos
                if abs_off and len(sig) < 4:
                    break                         # two or three bytes count only as the start of the file
                hits    = sig_offsets.setdefault(sig, [])
                if abs_off not in hits and len(hits) < max_hits:
                    hits.append(abs_off)
                    self.log(f"[SIG] {desc:<38} @ {hex(abs_off)}", "sig")
                start = pos + 1

    # ── Local entropy (sliding window) ──────────────────────
    def _local_entropy(self, chunk: bytes, chunk_base: int,
                       buf: bytes, zones: List[Dict],
                       cfg: OBinwalkConfig) -> bytes:
        """Measure every window once; the bytes later windows need are kept."""
        buf     = buf + chunk
        end_off = chunk_base + len(chunk)
        start   = end_off - len(buf)
        while self._ent_next + cfg.ent_window <= end_off:
            i   = self._ent_next - start
            ent = shannon_entropy_bytes(buf[i:i + cfg.ent_window])
            if ent >= cfg.ent_threshold:
                zones.append({"offset": self._ent_next,
                               "entropy": round(ent, 5),
                               "size": cfg.ent_window})
                if len(zones) > cfg.ent_max_zones * 2:
                    zones.sort(key=lambda z: z["entropy"], reverse=True)
                    del zones[cfg.ent_max_zones * 2:]
            self._ent_next += cfg.ent_step
        return buf[max(0, self._ent_next - start):]

    # ── Strings extraction ───────────────────────────────────
    def _extract_strings(self, chunk: bytes,
                         tail_ascii: bytes, tail_utf16: bytes,
                         seen: Set[str], sample: List[str],
                         max_sample: int, min_len: int = 6
                         ) -> Tuple[bytes, bytes]:
        if len(sample) >= max_sample:
            return tail_ascii, tail_utf16
        MAX_TAIL  = 8192
        pat_ascii = re.compile(rb"[ -~]{%d,}" % min_len)
        pat_utf16 = re.compile(rb"(?:[\x20-\x7E]\x00){%d,}" % max(min_len, 4))

        # ASCII
        data_a = tail_ascii + chunk
        for m in pat_ascii.finditer(data_a):
            t = m.group(0).decode("ascii", errors="ignore").strip()
            if t and len(t) <= 512 and t not in seen:
                seen.add(t)
                sample.append(t)
                if len(sample) >= max_sample:
                    break
        tail_ascii = data_a[-MAX_TAIL:]

        if len(sample) >= max_sample:
            return tail_ascii, tail_utf16

        # UTF-16LE (common in Windows malware / PE resources)
        data_u = tail_utf16 + chunk
        for m in pat_utf16.finditer(data_u):
            try:
                t = m.group(0).decode("utf-16le", errors="ignore").strip()
            except Exception:
                continue
            if t and len(t) >= min_len and len(t) <= 512 and t not in seen:
                seen.add(t)
                sample.append(t)
                if len(sample) >= max_sample:
                    break
        tail_utf16 = data_u[-MAX_TAIL:]

        if len(sample) >= max_sample:
            return tail_ascii, tail_utf16

        # UTF-8 (covers Arabic, CJK, Unicode paths)
        text_utf8 = chunk.decode("utf-8", errors="ignore")
        for m in re.finditer(r"[\w\-\./:\\@#?=&%+]{" + str(min_len) + r",}",
                              text_utf8, re.UNICODE):
            t = m.group(0).strip()
            if t and len(t) <= 512 and t not in seen:
                seen.add(t)
                sample.append(t)
                if len(sample) >= max_sample:
                    break

        return tail_ascii, tail_utf16

    # ── IOC extraction ───────────────────────────────────────
    def _extract_iocs(self, chunk: bytes, iocs: Dict, more: bool) -> bytes:
        """Read one block; the last word of it is kept for the next one, so nothing is split."""
        keep = b""
        if more:
            cut = max(chunk.rfind(ch, len(chunk) - 1024) for ch in (b"\0", b"\n", b" "))
            if cut > 0:
                chunk, keep = chunk[:cut + 1], chunk[cut + 1:]
        text = chunk.decode("utf-8", errors="ignore")

        for u in _RE_URL.findall(text):
            iocs["urls"].add(u)
        for e in _RE_EMAIL.findall(text):
            if len(e) <= 254:
                iocs["emails"].add(e)
        for ip in _RE_IP.findall(text):
            if not _is_bogon_ip(ip):
                iocs["ips"].add(ip)
        for d in _RE_DOMAIN.findall(text):
            if _looks_like_domain(d) and d not in iocs["urls"]:
                iocs["domains"].add(d)
        for p in _RE_WIN_PATH.findall(text):
            if len(p) <= 260:
                iocs["paths"].add(p)
        for p in _RE_UNX_PATH.findall(text):
            if isinstance(p, tuple):
                p = "".join(p)
            if 4 <= len(p) <= 300:
                iocs["paths"].add(p)

        for cve in _RE_CVE.findall(text):
            iocs["cves"].add(cve)
        for btc in _RE_BTC_ADDR.findall(text):
            if real_btc_address(btc):
                iocs["btc"].add(btc)
        for onion in _RE_ONION.findall(text):
            iocs["onion"].add(onion)
        for h in _RE_HASH_MD5.findall(text):
            iocs["hashes_md5"].add(h)
        for h in _RE_HASH_SHA1.findall(text):
            iocs["hashes_sha1"].add(h)
        for h in _RE_HASH_SHA256.findall(text):
            iocs["hashes_sha256"].add(h)

        # Binary patterns (mutex, registry)
        for m in _RE_MUTEX.finditer(chunk):
            iocs["mutex"].add(m.group(0).decode("utf-8", errors="replace"))
        for r in _RE_REGISTRY.finditer(chunk):
            iocs["registry"].add(r.group(0).decode("utf-8", errors="replace"))
        return keep

    # ── Polyglot heuristic ───────────────────────────────────
    def _polyglot(self, embeds: List[Dict], own_size: int) -> Dict:
        """Complete files that stand behind the end of the file itself. Signatures
        alone prove nothing: two letters like MZ occur in every large file."""
        cats: Dict[str, int] = {}
        for e in embeds:
            if own_size and e["offset_int"] >= own_size and e["state"] == "complete":
                cats[e["type"]] = cats.get(e["type"], 0) + 1
        return {
            "categories":      cats,
            "possible_polyglot": bool(cats),
            "has_executable":  bool(embedded_programs([e for e in embeds if own_size and e["offset_int"] >= own_size])),
        }
