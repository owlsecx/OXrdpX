from __future__ import annotations

from .presence import path_entries, path_is_dir, path_is_file
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .checks_sesman import audit_sesman, sesman_summary
from .checks_vnc import audit_vnc, vnc_summary
from .checks_xrdp import audit_xrdp, xrdp_summary
from .config_store import CONFIG
from .severity import PRODUCTS

_AUDITORS: Dict[str, Tuple[Any, Any]] = {
    "xrdp": (audit_xrdp, xrdp_summary),
    "sesman": (audit_sesman, sesman_summary),
    "tigervnc": (audit_vnc, vnc_summary),
    "x11vnc": (audit_vnc, vnc_summary),
    "tightvnc": (audit_vnc, vnc_summary),
}
# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

_XRDP_NAME_RE = re.compile(r"(^|/)xrdp\.ini$", re.I)
_SESMAN_NAME_RE = re.compile(r"(^|/)(sesman\.ini|xrdp-sesman\.ini)$", re.I)
_TIGER_NAME_RE = re.compile(r"(vncserver|tigervnc|config\.vnc|\.vnc/config$|vnc\.conf$)", re.I)
_X11_NAME_RE = re.compile(r"(x11vncrc|\.x11vncrc|x11vnc)", re.I)
_TIGHT_NAME_RE = re.compile(r"(tightvnc|tvnserver|WinVNC\.ini)", re.I)
_SKIP_DIRS = {".git", ".hg", ".svn", "proc", "sys", "dev", "run", "boot",
              "node_modules", "__pycache__", "lost+found"}

def classify_path(p: Path) -> Optional[str]:
    s = str(p).replace("\\", "/")
    name = p.name
    if re.search(r"/(?:man|doc|perl5|locale|icons|applications|bash-completion|pam[.]d)/", s) or \
            name.endswith((".pm", ".pl", ".py", ".sh", ".gz", ".desktop", ".md", ".html", ".cnf", ".pem")):
        return None
    if _XRDP_NAME_RE.search(s) or name.lower() == "xrdp.ini":
        return "xrdp"
    if _SESMAN_NAME_RE.search(s):
        return "sesman"
    if name.lower() in ("x11vncrc", ".x11vncrc") or (name.lower().startswith("x11vnc") and
                                                     name.endswith((".conf", ".cfg", ".rc", ".service"))):
        return "x11vnc"
    if _TIGHT_NAME_RE.search(s):
        return "tightvnc"
    if _TIGER_NAME_RE.search(s) or name.lower() in ("config", "vnc.conf"):
        # .vnc/config
        if p.parent.name == ".vnc" or "vnc" in name.lower() or "tigervnc" in s.lower():
            return "tigervnc"
    if name.endswith(".service"):
        try:
            t = p.read_text(errors="replace")[:4000]
        except OSError:
            return None
        if re.search(r"\bxrdp\b", t, re.I):
            return None                 # the unit starts xrdp, its settings are in xrdp.ini
        if re.search(r"\bx11vnc\b", t, re.I):
            return "x11vnc"
        if re.search(r"\b(vncserver|Xvnc|tigervnc)\b", t, re.I):
            return "tigervnc"
        if re.search(r"\btightvnc\b", t, re.I):
            return "tightvnc"
        if re.search(r"websockify|novnc", t, re.I):
            return "tigervnc"
    return None

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    found: Dict[str, List[Path]] = {k: [] for k in PRODUCTS}
    limit = limit or int(CONFIG.get("max_files", 600))
    max_depth = int(CONFIG.get("max_depth", 9))
    n = 0
    root = root.resolve()
    hints = [
        "etc/xrdp/xrdp.ini", "etc/xrdp/sesman.ini",
        "etc/tigervnc/vncserver-config-defaults", "etc/tigervnc/vncserver-config-mandatory",
        "etc/vnc.conf", "etc/x11vnc/x11vncrc", "etc/x11vncrc",
        "etc/systemd/system", "usr/lib/systemd/system",
    ]
    for h in hints:
        p = root / h
        if path_is_file(p):
            kind = classify_path(p)
            if kind:
                found[kind].append(p); n += 1
        elif path_is_dir(p):
            try:
                for sub in path_entries(p):
                    if path_is_file(sub):
                        kind = classify_path(sub)
                        if kind:
                            found[kind].append(sub); n += 1
            except OSError:
                pass
    for dirpath, dirnames, filenames in os.walk(root):
        depth = Path(dirpath).relative_to(root).parts if dirpath != str(root) else ()
        if len(depth) > max_depth:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if n >= limit:
                return found
            p = Path(dirpath) / fn
            kind = classify_path(p)
            if kind and p not in found[kind]:
                found[kind].append(p); n += 1
            # passwd files next to vnc configs
            if fn == "passwd" and Path(dirpath).name == ".vnc":
                if p not in found["tigervnc"]:
                    found["tigervnc"].append(p); n += 1
    return found

def expand_input(p: Path, product: str) -> List[Path]:
    if path_is_file(p):
        return [p]
    out: List[Path] = []
    if path_is_dir(p):
        for sub in sorted(p.rglob("*")):
            if path_is_file(sub) and classify_path(sub) == product:
                out.append(sub)
    return out
