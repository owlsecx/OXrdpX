from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .context import _TIGERVNC_KEYS

class IniFile:
    def __init__(self, path: Path, display: str = "") -> None:
        self.path = path
        self.display = display or str(path)
        self.sections: Dict[str, Dict[str, str]] = {}
        self.lines: Dict[Tuple[str, str], int] = {}
        self.duplicates: List[Tuple[str, str, int]] = []
        self.raw_lines: List[str] = []
        self.section_order: List[str] = []
        self.errors: List[str] = []
        self.unknown_keys: List[Tuple[str, str, int]] = []

    def get(self, section: str, key: str, default: Optional[str] = None) -> Optional[str]:
        sec = self.sections.get(section) or self.sections.get(section.lower())
        if not sec:
            # case-insensitive section scan
            for sn, sd in self.sections.items():
                if sn.lower() == section.lower():
                    sec = sd; break
        if not sec:
            return default
        if key in sec:
            return sec[key]
        for k, v in sec.items():
            if k.lower() == key.lower():
                return v
        return default

    def get_line(self, section: str, key: str) -> int:
        for (s, k), ln in self.lines.items():
            if s.lower() == section.lower() and k.lower() == key.lower():
                return ln
        return 0

    def section_names(self) -> List[str]:
        return list(self.section_order)

    def globals(self) -> Dict[str, str]:
        for name in ("Globals", "globals", "GLOBAL", ""):
            if name in self.sections:
                return self.sections[name]
        return {}

    def all_items(self) -> List[Tuple[str, str, str, int]]:
        out = []
        for sec, kv in self.sections.items():
            for k, v in kv.items():
                out.append((sec, k, v, self.lines.get((sec, k), 0)))
        return out

def parse_ini(text: str, path: Path, display: str = "",
              known: Optional[Set[str]] = None) -> IniFile:
    doc = IniFile(path, display)
    doc.raw_lines = text.splitlines()
    cur = "Globals"
    doc.sections[cur] = {}
    doc.section_order.append(cur)
    for i, raw in enumerate(doc.raw_lines, 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and "]" in line:
            cur = line[1:line.index("]")].strip()
            if cur not in doc.sections:
                doc.sections[cur] = {}
                doc.section_order.append(cur)
            continue
        perl = re.match(r"\$(\w+)\s*=\s*(['\"]?)(.*?)\2\s*;?\s*$", line)
        if perl:                        # Debian's TigerVNC files: $localhost = "yes";
            doc.sections[cur][perl.group(1)] = perl.group(3)
            doc.lines[(cur, perl.group(1))] = i
        elif "=" in line:
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip().strip('"').strip("'")
            if k in doc.sections[cur] and not k.lower().startswith("param"):    # param lines form a list
                doc.duplicates.append((cur, k, i))
            doc.sections[cur][k] = v
            doc.lines[(cur, k)] = i
            if known is not None and k.lower() not in {x.lower() for x in known}:
                # allow channel.* wildcards and Param*
                if not (k.lower().startswith("channel.") or k.lower().startswith("param")
                        or k.startswith("ls_") or k.startswith("Session")
                        or cur.lower() in ("channels", "sessionvariables", "loggingperlogger", "chansrvlogging")):
                    doc.unknown_keys.append((cur, k, i))
    return doc

def parse_kv_config(text: str, path: Path, display: str = "") -> IniFile:
    """TigerVNC config: bare key=value without sections."""
    return parse_ini(text, path, display, known=_TIGERVNC_KEYS)

# ═══════════════════════════════════════════════════════════════
# ARGV / SERVICE UNIT PARSING
# ═══════════════════════════════════════════════════════════════

_FLAG_RE = re.compile(
    r"(?<![\w-])(--?[A-Za-z][A-Za-z0-9_-]*)(?:(?:=|[ \t]+)(\"[^\"]*\"|'[^']*'|(?!-)[^\s\\]+))?")

def parse_flags(text: str) -> Dict[str, Any]:
    """Extract CLI-style flags from a script, unit ExecStart, or x11vncrc."""
    flags: Dict[str, Any] = {}
    lines_map: Dict[str, int] = {}
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        em = re.match(r"Environment=([A-Za-z0-9_]+)=(.*)$", s)
        if em:
            flags["env." + em.group(1)] = em.group(2).strip().strip('"')
            lines_map["env." + em.group(1)] = i
            continue
        em2 = re.match(r"EnvironmentFile=(.*)$", s)
        if em2:
            flags["EnvironmentFile"] = em2.group(1).strip()
            lines_map["EnvironmentFile"] = i
            continue
        for m in _FLAG_RE.finditer(s):
            key = m.group(1).lstrip("-")
            val = m.group(2)
            if val is not None:
                val = val.strip("\"'")
            else:
                val = True
            flags[key] = val
            lines_map[key] = i
            flags.setdefault(key.lower(), val)
    flags["_lines"] = lines_map
    return flags

def parse_x11vncrc(text: str) -> Dict[str, Any]:
    """x11vncrc is one-flag-per-line (no dashes required)."""
    flags: Dict[str, Any] = {}
    lines_map: Dict[str, int] = {}
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("-"):
            parts = shlex.split(s, posix=True)
            if not parts:
                continue
            key = parts[0].lstrip("-")
            val: Any = parts[1] if len(parts) > 1 else True
            flags[key] = val
            flags[key.lower()] = val
            lines_map[key] = i
        else:
            parts = s.split(None, 1)
            key = parts[0]
            val = parts[1] if len(parts) > 1 else True
            flags[key] = val
            flags[key.lower()] = val
            lines_map[key] = i
    flags["_lines"] = lines_map
    return flags
