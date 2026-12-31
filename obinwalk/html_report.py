from __future__ import annotations

from typing import Any, Dict, List

from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__, __version__, __website__

# ═══════════════════════════════════════════════════════════════
# HTML REPORT
# ═══════════════════════════════════════════════════════════════

_TONE = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "CLEAN": "ok"}


def _level(score: Dict[str, Any]) -> Any:
    return html_chip(score["level"].lower(), _TONE.get(score["level"], "info")), "n"


def _page(kind: str, meta: List[Any], body: str) -> str:
    return html_page("OBinwalk", __version__, f"{__author__} · {__website__}", kind, meta, body)


def report_page(r: Dict[str, Any]) -> str:
    """Self-contained page for one file; every name and string of the file is escaped."""
    score, entropy, target = r["threat_score"], r["entropy"], r["target"]
    body = html_tiles([("Threat score", score["total"], score["level"].lower()),
                       ("Entropy", f"{entropy['global']:.3f}", entropy["assessment"].replace("_", " ")),
                       ("Embedded files", len(r["embedded_objects"]), "found"),
                       ("Indicators", sum(len(v) for v in r["iocs"].values()), "found")])
    if score["breakdown"]:
        body += html_bars("What the score is made of", sorted(score["breakdown"].items(), key=lambda x: -x[1])[:15])
    body += "<h2>Hashes</h2>" + html_table(["Kind", "Value"], [[k.upper(), v] for k, v in r["hashes"].items()])
    for name, info in r["format"].items():
        if info:
            body += f"<h2>{name.upper()} header</h2>" + html_table(
                ["Field", "Value"], [[k.replace("_", " "), str(v)] for k, v in info.items() if not isinstance(v, (list, dict))])
    if r["pe_section_entropy"]:
        body += "<h2>Sections</h2>" + html_table(
            ["Name", "Entropy", "Flags"], [[s["name"], (f"{s['entropy']:.3f}", "n"), ", ".join(s.get("flags", []))] for s in r["pe_section_entropy"]])
    notes = [["packer", p] for p in r["packers"]] + [["anti-analysis", a] for a in r["anti_analysis"]]
    notes += [["import", f"{i['import']} — {i['description']}"] for i in r["suspicious_imports"]]
    notes += [["rule", f"{y['rule']} — {y['description']}"] for y in r["yara_matches"]]
    if notes:
        body += "<h2>Observations</h2>" + html_table(["Kind", "Detail"], notes)
    if r["embedded_objects"]:
        body += "<h2>Embedded files</h2>" + html_table(
            ["Type", "Offset", "Bytes", "State", "Entropy"],
            [[e["type"], (e["offset"], "n"), (f"{e['size']:,}", "n"), (html_chip(e["state"], "ok" if e["state"] == "complete" else "high"), "n"),
              (f"{e['entropy']:.3f}", "n")] for e in r["embedded_objects"]])
    if r["signatures"]:
        body += "<h2>Signatures (first bytes only)</h2>" + html_table(
            ["Category", "Name", "Hits", "First at"], [[s["category"], s["description"], (str(s["hit_count"]), "n"), (s["hits"][0], "n")] for s in r["signatures"]])
    iocs = [[k.replace("_", " "), v] for k, values in r["iocs"].items() for v in values]
    if iocs:
        body += "<h2>Indicators</h2>" + html_search("Filter indicators…") + html_table(["Kind", "Value"], iocs, find=True)
    return _page("binary analysis", [("Started", r["started_at"]), ("File", target["path"]), ("Size", target["size_human"])], body)


def batch_page(results: List[Dict[str, Any]], folder: str) -> str:
    count: Dict[str, int] = {}
    for r in results:
        count[r["threat_score"]["level"]] = count.get(r["threat_score"]["level"], 0) + 1
    body = html_tiles([("Files", len(results), "scanned")] + [(k.capitalize(), count.get(k, 0), "files") for k in list(_TONE)[:4]])
    rows = [[_level(r["threat_score"]), (str(r["threat_score"]["total"]), "n"), r["target"]["path"], (f"{r['entropy']['global']:.3f}", "n"),
             ", ".join(r["threat_score"]["breakdown"]), r["hashes"]["sha256"]]
            for r in sorted(results, key=lambda r: -r["threat_score"]["total"])]
    body += "<h2>Files</h2>" + html_search("Filter files…") + html_table(["Level", "Score", "File", "Entropy", "Why", "SHA-256"], rows, find=True)
    return _page("batch scan", [("Started", results[0]["started_at"]), ("Folder", folder)], body)
