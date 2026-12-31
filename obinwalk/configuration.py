from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from typing import Dict, Optional

@dataclass
class OBinwalkConfig:
    # Engine
    chunk_size:           int   = 65536
    ent_window:           int   = 4096
    ent_step:             int   = 2048
    ent_threshold:        float = 7.0
    ent_max_zones:        int   = 100
    max_strings_sample:   int   = 2000
    min_string_len:       int   = 6
    max_hits_per_sig:     int   = 20
    max_carve_embeds:     int   = 50
    max_batch_files:      int   = 500
    max_carve_bytes:      int   = 256 * 1024 * 1024 # per extracted embed
    header_read_size:     int   = 2 * 1024 * 1024   # 2 MB for PE/ELF header
    # Output
    output_dir:           str   = "obinwalk_results"
    save_json:            bool  = True
    save_html:            bool  = True
    save_log:             bool  = True
    show_strings_preview: int   = 30
    show_ioc_preview:     int   = 20
    show_zones_preview:   int   = 10
    # Heuristics
    threat_score_threshold: int = 40
    enable_carving:         bool = True
    enable_yara_rules:      bool = True
    enable_anti_analysis:   bool = True
    enable_import_scan:     bool = True
    # CLI
    verbose:              bool  = False
    quiet:                bool  = False
    no_color:             bool  = False

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict) -> "OBinwalkConfig":
        valid = {k for k in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in d.items() if k in valid})

    def save(self, path: str):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)

    @classmethod
    def load(cls, path: str) -> "OBinwalkConfig":
        with open(path, "r", encoding="utf-8") as f:
            return cls.from_dict(json.load(f))


_CFG:           OBinwalkConfig       = OBinwalkConfig()


_LAST_REPORT:   Optional[Dict]       = None


_CONFIG_FILE                         = os.path.expanduser("~/.obinwalk_config.json")
