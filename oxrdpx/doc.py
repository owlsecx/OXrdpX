from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .context import Ctx, _SESMAN_KNOWN_KEYS, _XRDP_KNOWN_KEYS
from .parsers import IniFile, parse_flags, parse_ini, parse_kv_config, parse_x11vncrc

class Doc:
    """One logical remote-desktop configuration target."""

    def __init__(self, product: str, paths: List[Path], ctx: Ctx, display: str = "") -> None:
        self.product = product
        self.paths = paths
        self.ctx = ctx
        self.display = display or (ctx.display(paths[0]) if paths else product)
        self.ini: Optional[IniFile] = None
        self.flags: Dict[str, Any] = {}
        self.text: str = ""
        self.texts: Dict[str, str] = {}
        self.read_errors: List[Tuple[str, str]] = []
        self.extras: Dict[str, Any] = {}

    def load(self) -> "Doc":
        for p in self.paths:
            disp = self.ctx.display(p)
            try:
                raw = p.read_bytes()
            except OSError as e:
                self.read_errors.append((disp, str(e)))
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = raw.decode("latin-1", errors="replace")
            self.texts[disp] = text
            self.text += text + "\n"
            name = p.name.lower()
            if self.product in ("xrdp", "sesman") or name.endswith(".ini"):
                known = _XRDP_KNOWN_KEYS if self.product == "xrdp" else (
                    _SESMAN_KNOWN_KEYS if self.product == "sesman" else None)
                self.ini = parse_ini(text, p, disp, known=known)
            elif self.product == "x11vnc" or name in ("x11vncrc", ".x11vncrc"):
                self.flags = parse_x11vncrc(text)
            elif name.endswith(".service") or name.endswith(".conf") or "vncserver" in name:
                if "=" in text and "[" in text and "Unit]" in text:
                    self.flags = parse_flags(text)
                else:
                    self.ini = parse_kv_config(text, p, disp)
                    self.flags = parse_flags(text)
            else:
                self.ini = parse_kv_config(text, p, disp)
                if not self.flags:
                    self.flags = parse_flags(text)
        return self
