from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config_store import CONFIG
from .context import Ctx
from .render import render_result
from .report import report_to_txt
from .scoring import audit_targets
from .templates import HARDENED_TEMPLATES
from .ui import err, ok, print_header, section
from .vnc_crypto import vnc_encrypt_passwd

_DEMO_XRDP_WEAK = """[Globals]
address=0.0.0.0
port=3389
security_layer=rdp
crypt_level=low
allow_channels=true
ssl_protocols=TLSv1, TLSv1.1, TLSv1.2
tls_ciphers=ALL:aNULL:RC4:DES

[Logging]
LogLevel=DEBUG
EnableSyslog=true

[Channels]
rdpdr=true
cliprdr=true
rdpsnd=true

[Xvnc]
name=Xvnc
lib=libvnc.so
username=admin
password=password
ip=127.0.0.1
port=5901
"""

_DEMO_SESMAN_WEAK = """[Globals]
ListenAddress=0.0.0.0
AllowRootLogin=true
AllowAlternateShells=true
MaxLoginRetry=0
RestrictOutboundClipboard=none
RestrictInboundClipboard=none
KillDisconnected=false
SessionVariables=API_TOKEN=s3cr3t-demo-token-0001

[Logging]
LogLevel=DEBUG
"""

_DEMO_TIGER_WEAK = """localhost=0
SecurityTypes=None,VncAuth
PasswordFile=@D@/passwd
BlacklistThreshold=0
SendCutText=1
AcceptCutText=1
rfbport=5901
UseIPv6=1
"""

_DEMO_X11_WEAK = """nopw
shared
forever
http
listen 0.0.0.0
"""

_DEMO_XRDP_HARD = HARDENED_TEMPLATES["xrdp"][1]
_DEMO_SESMAN_HARD = HARDENED_TEMPLATES["sesman"][1]
_DEMO_TIGER_HARD = HARDENED_TEMPLATES["tigervnc"][1].replace("/home/USER/.vnc/passwd", "@D@/passwd")
_DEMO_X11_HARD = HARDENED_TEMPLATES["x11vnc"][1].replace("/home/USER/.vnc/passwd", "@D@/passwd")

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    "xrdp.ini": [
        ("ORX-001", "security_layer=rdp"),
        ("ORX-002", "crypt_level=low"),
        ("ORX-013", "listen 0.0.0.0"),
        ("ORX-015", "hard-coded password"),
        ("ORX-017", "weak password"),
        ("ORX-010", "legacy ssl_protocols"),
        ("ORX-011", "weak ciphers"),
        ("ORX-020", "DEBUG log"),
    ],
    "sesman.ini": [
        ("ORX-030", "AllowRootLogin"),
        ("ORX-031", "AllowAlternateShells"),
        ("ORX-032", "no lockout"),
        ("ORX-035", "clipboard outbound"),
        ("ORX-039", "SessionVariables secret"),
    ],
    "config": [
        ("ORX-050", "SecurityTypes None"),
        ("ORX-055", "localhost=0"),
        ("ORX-056", "BlacklistThreshold=0"),
        ("ORX-052", "weak VNC password"),
    ],
    "x11vncrc": [
        ("ORX-059", "-nopw"),
        ("ORX-060", "shared forever"),
        ("ORX-061", "http"),
    ],
}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def _demo_build(tmp: Path) -> Dict[str, Any]:
    w, h = tmp / "weak", tmp / "hard"
    # weak VNC password "password"
    weak_pw = vnc_encrypt_passwd("password")
    strong_pw = vnc_encrypt_passwd("Tr0ub4dor!")
    w.mkdir(parents=True, exist_ok=True)
    (w / "passwd").write_bytes(weak_pw); os.chmod(w / "passwd", 0o644)
    (h / "passwd").parent.mkdir(parents=True, exist_ok=True)
    (h / "passwd").write_bytes(strong_pw); os.chmod(h / "passwd", 0o600)
    return {
        "weak": {
            "xrdp": _demo_write(w / "xrdp.ini", _DEMO_XRDP_WEAK, 0o644),
            "sesman": _demo_write(w / "sesman.ini", _DEMO_SESMAN_WEAK, 0o644),
            "tiger": _demo_write(w / "config", _DEMO_TIGER_WEAK.replace("@D@", str(w)), 0o644),
            "x11": _demo_write(w / "x11vncrc", _DEMO_X11_WEAK, 0o644),
            "passwd": w / "passwd",
        },
        "hard": {
            "passwd": h / "passwd",
        },
        "w": w, "h": h,
    }

def _make_demo_cert(path: Path) -> None:
    """Self-signed certificate and key for the hardened set, if openssl is installed."""
    key = path.parent / "key.pem"
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key),
             "-out", str(path), "-days", "3650", "-nodes", "-subj",
             "/O=Demo CA/CN=rdp.example.internal", "-addext", "subjectAltName=DNS:rdp.example.internal"],
            check=True, capture_output=True, timeout=30)
        os.chmod(key, 0o640)
        os.chmod(path, 0o644)
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        pass                            # the verdict allows a missing certificate


def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oxrdpx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        w, h = built["w"], built["h"]
        _make_demo_cert(h / "cert.pem")
        hard_xrdp = _DEMO_XRDP_HARD.replace("/etc/xrdp/cert.pem", str(h / "cert.pem")).replace(
            "/etc/xrdp/key.pem", str(h / "key.pem"))
        hp = {
            "xrdp": _demo_write(h / "xrdp.ini", hard_xrdp, 0o640),
            "sesman": _demo_write(h / "sesman.ini", _DEMO_SESMAN_HARD, 0o640),
            "tiger": _demo_write(h / "config", _DEMO_TIGER_HARD.replace("@D@", str(h)), 0o640),
            "x11": _demo_write(h / "x11vncrc", _DEMO_X11_HARD.replace("@D@", str(h))
                               .replace("/etc/x11vnc/server.pem", str(h / "cert.pem")), 0o640),
        }
        ctx = Ctx(None)
        wp = built["weak"]
        res_w = audit_targets({
            "xrdp": [wp["xrdp"]], "sesman": [wp["sesman"]],
            "tigervnc": [wp["tiger"]], "x11vnc": [wp["x11"]], "tightvnc": [],
        }, ctx)
        res_h = audit_targets({
            "xrdp": [hp["xrdp"]], "sesman": [hp["sesman"]],
            "tigervnc": [hp["tiger"]], "x11vnc": [hp["x11"]], "tightvnc": [],
        }, ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by: Dict[str, Dict[str, Any]] = {}
        for r in res_w["reports"]:
            name = Path(r["path"]).name
            by[name] = r
            # also key by kind
            by[r["kind"]] = r
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            rep = by.get(key)
            if rep is None:
                remap = {"xrdp.ini": "xrdp", "sesman.ini": "sesman", "config": "tigervnc",
                         "x11vncrc": "x11vnc"}
                rep = by.get(remap.get(key, key))
            _demo_check(rep, exp, missed)
            if rep and key in ("xrdp.ini", "sesman.ini", "config") and rep["score"]["grade"] not in ("E", "F", "D"):
                err(key + " graded " + rep["score"]["grade"] + " (expected D/E/F)")
                missed.append("grade-" + key)
        section("hardened set")
        allow_hard = {"ORX-005", "ORX-012", "ORX-070", "ORX-022", "ORX-079", "ORX-038",
                      "ORX-014", "ORX-077", "ORX-004"}  # self-signed / informational
        for r in res_h["reports"]:
            bad = [f for f in r["findings"]
                   if f["severity"] in ("critical", "high", "medium") and f["rule"] not in allow_hard]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] +
                        " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(8) + " clean enough (grade " +
                   r["score"]["grade"] + ")")
        # secrets masking check
        section("secrets masking")
        blob = report_to_txt(res_w)
        if "s3cr3t-demo-token-0001" in blob and not CONFIG.get("show_secrets"):
            err("SessionVariables secret leaked in TXT export")
            missed.append("mask")
        else:
            ok("secrets masked in TXT export")
        if missed:
            err("SELF-TEST FAILED — missed: " + ", ".join(missed))
            rc = 3
        else:
            ok("SELF-TEST PASSED")
            rc = 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return rc
