from __future__ import annotations

from .html_report import batch_page, report_page
import csv
import json
import os
import re
from typing import Dict, List

from .helpers import ts_compact

def _save_json(report: Dict, out_dir: str, filename: str = "") -> str:
    os.makedirs(out_dir, exist_ok=True)
    if not filename:
        name     = report.get("target", {}).get("name", "file")
        safe     = re.sub(r'[^\w\.\-]', '_', name)[:50]
        filename = f"obinwalk_{safe}_{ts_compact()}.json"
    path = os.path.join(out_dir, filename)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    return path


def _save_batch_csv(results: List[Dict], out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path   = os.path.join(out_dir, f"obinwalk_batch_{ts_compact()}.csv")
    fields = ["file","size","entropy","level","threat_score","threat_level",
              "elf","pe","macho","packers","anti_analysis","yara_matches",
              "signatures","polyglot","ioc_total","strings","embeds","md5","sha256"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in results:
            en   = r.get("entropy",  {})
            iocs = r.get("iocs",     {})
            fmt  = r.get("format",   {})
            ts   = r.get("threat_score", {})
            w.writerow({
                "file":         r.get("target",{}).get("name",""),
                "size":         r.get("target",{}).get("size_bytes",""),
                "entropy":      en.get("global",""),
                "level":        en.get("assessment",""),
                "threat_score": ts.get("total",""),
                "threat_level": ts.get("level",""),
                "elf":          bool(fmt.get("elf")),
                "pe":           bool(fmt.get("pe")),
                "macho":        bool(fmt.get("macho")),
                "packers":      ";".join(r.get("packers",[])),
                "anti_analysis":len(r.get("anti_analysis",[])),
                "yara_matches": ";".join(m["rule"] for m in r.get("yara_matches",[])),
                "signatures":   len(r.get("signatures",[])),
                "polyglot":     r.get("polyglot",{}).get("possible_polyglot",""),
                "ioc_total":    sum(len(v) for v in iocs.values()),
                "strings":      len(r.get("strings_sample",[])),
                "embeds":       len(r.get("embedded_objects",[])),
                "md5":          r.get("hashes",{}).get("md5",""),
                "sha256":       r.get("hashes",{}).get("sha256",""),
            })
    return path


def _save_html(report: Dict, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    safe = re.sub(r'[^\w\.\-]', '_', report["target"]["name"])[:50]
    path = os.path.join(out_dir, f"obinwalk_{safe}_{ts_compact()}.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(report_page(report))
    return path


def _save_batch_html(results: List[Dict], folder: str, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"obinwalk_batch_{ts_compact()}.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(batch_page(results, folder))
    return path
