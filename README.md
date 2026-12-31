<h1 align="center">🦉 OBinwalk</h1>

<p align="center"><b>Binary Forensic Analyzer</b><br/>
magic signatures · entropy · PE/ELF/Mach-O · strings &amp; IOC · YARA-like rules · carving</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBinwalk/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only files you are authorised to inspect. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBinwalk is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBinwalk inspects a binary and scores how suspicious it is. It identifies the
file from an extended magic-signature set, measures entropy, parses PE / ELF /
Mach-O headers (sections, imports, arch), pulls strings and IOCs, runs YARA-like
rules, spots packers and anti-analysis tricks, carves embedded objects, and
combines it all into a heuristic threat score.

---

## 💭 Why I built this

When a sample lands on my desk I want one pass that answers the obvious
questions: what is it really, is it packed (entropy + packer signatures), does
it import the usual injection/anti-debug APIs, are there embedded files hiding
inside it, and does anything match a known-bad pattern. Running binwalk, a PE
parser, a strings/IOC grep and a YARA scan separately is slow and the results
don't add up to a verdict. I wanted a single analyzer that does all of it from
the file alone and gives a threat score I can triage on — with a CLI exit code
I can wire into a pipeline. That is OBinwalk.

---

## ✨ Features

- **Magic signatures** (extended) and **entropy** with a packed verdict
- **PE / ELF / Mach-O** parsers — headers, sections, imports, arch table
- **Strings + IOC** extraction, detection of a **second file behind the end**
- **YARA-like rules**, **packer** identification, **anti-analysis** detection
- **Suspicious-import** indicators and a **heuristic threat score**
- **Embedded-binary carving** — the structure of each format is followed to its exact
  end, so an extracted object equals the original
- **Reports** — HTML, JSON, CSV and Markdown
- Interactive menu + CLI: `--scan`, `--batch`, `--entropy`, `--carve`,
  `--json` / `--json-stdout`
- Exit codes `0..4` (CLEAN→CRITICAL) for `--scan` — CI-friendly

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBinwalk` from the
[v2.0.0 release](https://github.com/owlsecx/OBinwalk/releases/tag/v2.0.0):

```bash
chmod +x OBinwalk
./OBinwalk
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBinwalk.git
cd OBinwalk
python3 -m obinwalk --help
```

---

## 🚀 Usage

```bash
OBinwalk                                   # interactive menu
OBinwalk --scan malware.exe                # scan a single file
OBinwalk --scan sample.bin --json-stdout | jq .threat_score
OBinwalk --batch /samples/                 # batch scan a folder
OBinwalk --entropy firmware.bin            # quick entropy only
OBinwalk --carve firmware.bin -o carved/   # extract embedded objects
```

Exit codes of `--scan`: `0` clean, `1` low, `2` medium, `3` high, `4` critical, `5` error.

Run `python3 -m obinwalk` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
obinwalk/
obinwalk/__init__.py
obinwalk/__main__.py
obinwalk/anti_analysis.py
obinwalk/arch_table.py
obinwalk/argument_parser.py
obinwalk/banner.py
obinwalk/byte_freq.py
obinwalk/carve.py
obinwalk/cli.py
obinwalk/configuration.py
obinwalk/elf.py
obinwalk/embedded.py
obinwalk/entry.py
obinwalk/extent.py
obinwalk/forensic_engine.py
obinwalk/help.py
obinwalk/helpers.py
obinwalk/html_report.py
obinwalk/htmlkit.py
obinwalk/identity.py
obinwalk/interrupt.py
obinwalk/ioc_helper.py
obinwalk/live_log_callback.py
obinwalk/macho.py
obinwalk/magic.py
obinwalk/main_menu.py
obinwalk/modules.py
obinwalk/packers.py
obinwalk/pe.py
obinwalk/render.py
obinwalk/save_helpers.py
obinwalk/suspicious_imports.py
obinwalk/terminal_colors.py
obinwalk/threat_score.py
obinwalk/yara_like_rules.py
```

---

## 🔍 Transparency

OBinwalk is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBinwalk/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
