from __future__ import annotations

from .presence import path_exists, path_is_dir, path_is_file
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .config_store import CONFIG
from .context import _HOOK_DANGER_RE, _SENSITIVE_ENV_RE, as_int, host_scope, is_group_writable, is_weak_password, is_world_readable, is_world_writable, mask_secret, mode_str, tb
from .doc import Doc
from .rules import finding
from .severity import PRODUCTS
from .vnc_crypto import vnc_decrypt_passwd_file

def _flag(doc: Doc, *names: str) -> Tuple[Any, int]:
    lines = doc.flags.get("_lines") or {}
    for n in names:
        if n in doc.flags:
            return doc.flags[n], int(lines.get(n, 0) or 0)
        if n.lower() in doc.flags:
            return doc.flags[n.lower()], int(lines.get(n, 0) or lines.get(n.lower(), 0) or 0)
    if doc.ini:
        for n in names:
            for sec in doc.ini.section_names():
                v = doc.ini.get(sec, n)
                if v is not None:
                    return v, doc.ini.get_line(sec, n)
    return None, 0

def _cfg(doc: Doc, key: str) -> Optional[str]:
    v, _ = _flag(doc, key)
    if v is True:
        return "1"
    if v is False or v is None:
        return None
    return str(v)

def check_vnc_auth(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    disp = doc.display
    st, ln = _flag(doc, "SecurityTypes", "securitytypes")
    nopw, ln2 = _flag(doc, "nopw", "NOPW")
    if nopw is True or (isinstance(nopw, str) and nopw.lower() in ("1", "true", "yes")):
        rid = "ORX-059" if doc.product == "x11vnc" else "ORX-050"
        ff.append(finding(rid, evidence="-nopw", file=disp, line=ln2))
    if st is not None:
        parts = [p.strip() for p in re.split(r"[\s,]+", str(st)) if p.strip()]
        low = [p.lower() for p in parts]
        if any(p in ("none", "nopw") for p in low):
            ff.append(finding("ORX-050", evidence="SecurityTypes=" + str(st), file=disp, line=ln))
        elif any(p in ("vncauth", "ra2", "ra2ne") for p in low) and not any(
                "tls" in p or "x509" in p or "vencrypt" in p for p in low):
            ff.append(finding("ORX-054", evidence="SecurityTypes=" + str(st) + " (no TLS)", file=disp, line=ln))
        elif any(p in ("ra2", "ra2ne") for p in low):
            ff.append(finding("ORX-054", evidence="SecurityTypes=" + str(st), file=disp, line=ln))

    # password file
    pwfile, ln = _flag(doc, "PasswordFile", "passwd", "rfbauth", "rfbauth")
    # x11vnc -passwd literal
    litpw, ln3 = _flag(doc, "passwd")
    if doc.product == "x11vnc" and isinstance(litpw, str) and litpw not in ("True", "True"):
        # could be path or literal — if short and no slash, treat as literal
        if "/" not in litpw and not path_exists(Path(litpw)):
            if litpw == "" or is_weak_password(litpw):
                ff.append(finding("ORX-059", evidence="-passwd=" + mask_secret(litpw), file=disp, line=ln3))
            else:
                ff.append(finding("ORX-015", evidence="-passwd=" + mask_secret(litpw), file=disp, line=ln3,
                                  title="x11vnc password on command line"))

    paths_to_check: List[Tuple[Path, int]] = []
    if isinstance(pwfile, str) and pwfile not in ("", "True", "1"):
        paths_to_check.append((doc.ctx.real(pwfile, doc.paths[0].parent if doc.paths else None), ln))
    for p in doc.paths:
        for cand in (p.parent / "passwd", p.parent / ".vnc" / "passwd",
                     p.parent.parent / ".vnc" / "passwd"):
            if path_is_file(cand):
                paths_to_check.append((cand, 0))

    seen: Set[str] = set()
    for pp, ln in paths_to_check:
        key = str(pp.resolve()) if path_exists(pp) else str(pp)
        if key in seen:
            continue
        seen.add(key)
        if not path_is_file(pp):
            if pwfile:
                ff.append(finding("ORX-051", evidence="PasswordFile missing: " + str(pwfile), file=disp, line=ln))
            continue
        if is_world_readable(pp) or is_world_writable(pp) or is_group_writable(pp):
            ff.append(finding("ORX-058", evidence=doc.ctx.display(pp) + " mode " + mode_str(pp),
                              file=doc.ctx.display(pp)))
        if CONFIG.get("decrypt_vnc_passwd", True):
            full, view = vnc_decrypt_passwd_file(pp)
            if full is None:
                ff.append(finding("ORX-051", evidence="cannot decrypt " + doc.ctx.display(pp), file=disp))
            elif full == "":
                ff.append(finding("ORX-051", evidence="blank password in " + doc.ctx.display(pp), file=disp))
            else:
                if is_weak_password(full):
                    ff.append(finding("ORX-052", evidence="password=" + mask_secret(full) +
                                      " in " + doc.ctx.display(pp), file=disp))
                elif len(full) < int(CONFIG.get("min_password_len", 8)):
                    ff.append(finding("ORX-053", evidence="len=" + str(len(full)) + " password=" +
                                      mask_secret(full), file=disp))
                if view is not None and view == full:
                    ff.append(finding("ORX-057", evidence="view-only equals full password", file=disp))
                elif view is not None and is_weak_password(view):
                    ff.append(finding("ORX-052", evidence="view-only password=" + mask_secret(view),
                                      file=disp, severity="high"))
    return ff

def check_vnc_exposure(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    disp = doc.display
    local, ln = _flag(doc, "localhost", "Localhost", "rfblisten", "rfbListen", "listen")
    # TigerVNC: localhost=1 is safe; localhost=0 is open
    open_bind = unset = False
    evidence = ""
    if local is True or (isinstance(local, str) and local.lower() in ("1", "true", "yes", "127.0.0.1", "::1")):
        open_bind = False
    elif local is False or (isinstance(local, str) and local.lower() in ("0", "false", "no")):
        open_bind = True
        evidence = "localhost=" + str(local)
    elif isinstance(local, str) and host_scope(local) in ("wildcard", "public"):
        open_bind = True
        evidence = "listen=" + local
    else:
        # default for many VNC servers is open; flag medium when unset on tigervnc
        if doc.product in ("tigervnc", "tightvnc") and local is None:
            # Debian's own files mean "only localhost" as long as no security type is set
            debian = any(n in doc.paths[0].name for n in ("vncserver-config-", "tigervnc.conf"))
            if not (debian and _flag(doc, "SecurityTypes", "securitytypes")[0] is None):
                open_bind, unset = True, True
                evidence = "localhost unset (open on many builds)"
    if open_bind:
        ff.append(finding("ORX-055", evidence=evidence or "open listen", file=disp, line=ln,
                          severity="medium" if unset else None))

    port, ln2 = _flag(doc, "rfbport", "RFBPORT", "port")
    pn = as_int(port, None)
    if pn is not None and 5900 <= pn <= 5910 and open_bind:
        ff.append(finding("ORX-078", evidence="rfbport=" + str(pn), file=disp, line=ln2))

    ipv6, ln3 = _flag(doc, "UseIPv6", "useipv6")
    if tb(ipv6) is True and open_bind:
        ff.append(finding("ORX-074", evidence="UseIPv6=" + str(ipv6), file=disp, line=ln3))
    return ff

def check_vnc_lockout(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    disp = doc.display
    bt, ln = _flag(doc, "BlacklistThreshold", "blacklistthreshold")
    if doc.product == "tigervnc":
        if bt is not None:          # unset means 5 attempts
            nbt = as_int(bt)
            if nbt is not None and nbt == 0:
                ff.append(finding("ORX-056", evidence="BlacklistThreshold=0", file=disp, line=ln))
    return ff

def check_vnc_clipboard(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    disp = doc.display
    send, ln = _flag(doc, "SendCutText", "sendcuttext")
    acc, ln2 = _flag(doc, "AcceptCutText", "acceptcuttext")
    if tb(send) is True or tb(acc) is True:
        ff.append(finding("ORX-062", evidence="SendCutText=" + str(send) + " AcceptCutText=" + str(acc),
                          file=disp, line=ln or ln2))
    return ff

def check_x11vnc_extras(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if doc.product != "x11vnc":
        return ff
    disp = doc.display
    shared, _ = _flag(doc, "shared")
    forever, _ = _flag(doc, "forever")
    if shared and forever:
        ff.append(finding("ORX-060", evidence="-shared -forever", file=disp))
    http, _ = _flag(doc, "http", "httpport", "httpdir")
    if http:
        ff.append(finding("ORX-061", evidence="-http " + str(http), file=disp))
    unixpw, _ = _flag(doc, "unixpw", "unixpw_system")
    ssl, _ = _flag(doc, "ssl", "sslonly")
    if unixpw and not ssl:
        ff.append(finding("ORX-059", evidence="-unixpw without -ssl", file=disp, severity="high"))
    return ff

def check_vnc_xstartup(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    candidates = []
    for p in doc.paths:
        candidates.extend([p.parent / "xstartup", p.parent / ".vnc" / "xstartup"])
    for xp in candidates:
        if not path_is_file(xp):
            continue
        try:
            text = xp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _HOOK_DANGER_RE.search(text):
            ff.append(finding("ORX-064", evidence="suspicious command in " + doc.ctx.display(xp),
                              file=doc.ctx.display(xp)))
    return ff

def check_websockify(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    text = doc.text
    if not re.search(r"websockify|novnc", text, re.I):
        return ff
    disp = doc.display
    has_cert = bool(re.search(r"--cert|--ssl-only|--key", text))
    has_auth = bool(re.search(r"--auth|--web-auth|--token|vnc_auth", text, re.I))
    if not has_cert or not has_auth:
        ff.append(finding("ORX-065", evidence="websockify/noVNC without TLS and/or auth", file=disp))
    return ff

def check_tightvnc(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if doc.product != "tightvnc":
        return ff
    disp = doc.display
    for key in ("Password", "password", "PasswordViewOnly", "passwordviewonly"):
        v, ln = _flag(doc, key)
        if v is None:
            continue
        s = str(v)
        # hex-encoded MS Logon style — if empty or short hex
        if s == "" or s in ("0000000000000000", "0" * 16):
            ff.append(finding("ORX-063", evidence=key + "=<empty>", file=disp, line=ln))
        elif len(s) < 8:
            ff.append(finding("ORX-063", evidence=key + "=" + mask_secret(s), file=disp, line=ln))
    return ff

def check_unit_secrets(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    disp = doc.display
    for k, v in doc.flags.items():
        if k.startswith("env.") and _SENSITIVE_ENV_RE.search(k):
            ff.append(finding("ORX-073", evidence=k + "=" + mask_secret(v), file=disp))
        if k.lower() in ("password", "passwd", "vncpassword") and isinstance(v, str):
            ff.append(finding("ORX-073", evidence=k + "=" + mask_secret(v), file=disp))
    if "EnvironmentFile" in doc.flags:
        ef = doc.ctx.real(str(doc.flags["EnvironmentFile"]).lstrip("-"),
                          doc.paths[0].parent if doc.paths else None)
        if path_is_file(ef):
            try:
                for i, line in enumerate(ef.read_text(errors="replace").splitlines(), 1):
                    if "=" in line and _SENSITIVE_ENV_RE.search(line.split("=", 1)[0]):
                        k, val = line.split("=", 1)
                        ff.append(finding("ORX-073", evidence=k.strip() + "=" + mask_secret(val.strip()),
                                          file=doc.ctx.display(ef), line=i))
            except OSError:
                pass
    return ff

def check_perms(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return ff
    for p in doc.paths:
        disp = doc.ctx.display(p)
        if not path_is_file(p):
            continue
        if is_world_writable(p) or is_group_writable(p):
            ff.append(finding("ORX-068", evidence="mode " + mode_str(p), file=disp))
        # configs with secrets should not be world-readable
        try:
            txt = doc.texts.get(disp) or p.read_text(errors="replace")
        except OSError:
            txt = ""
        if is_world_readable(p) and (re.search(r"(?im)^\s*\$?password\w*\s*=\s*(?!ask|\s*$)\S", txt) or p.suffix == ".pem"
                                     or "passwd" in p.name):
            ff.append(finding("ORX-042", evidence="mode " + mode_str(p) + " world-readable with secrets",
                              file=disp))
        # log dirs
        for ld in (p.parent / "log", p.parent / "logs", Path("/var/log/xrdp"), Path("/var/log/vnc")):
            candidate = doc.ctx.real(str(ld)) if doc.ctx.root else ld
            if path_is_dir(candidate) and is_world_readable(candidate):
                ff.append(finding("ORX-069", evidence=doc.ctx.display(candidate) + " mode " +
                                  mode_str(candidate), file=doc.ctx.display(candidate)))
    return ff

def vnc_summary(doc: Doc) -> Dict[str, Any]:
    s: Dict[str, Any] = {"role": PRODUCTS.get(doc.product, doc.product)}
    for k in ("SecurityTypes", "localhost", "PasswordFile", "rfbport", "BlacklistThreshold",
              "nopw", "shared", "forever"):
        v, _ = _flag(doc, k)
        if v is not None:
            s[k] = v
    return s

def audit_vnc(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (check_vnc_auth, check_vnc_exposure, check_vnc_lockout, check_vnc_clipboard,
               check_x11vnc_extras, check_vnc_xstartup, check_websockify, check_tightvnc,
               check_unit_secrets):
        try:
            ff.extend(fn(doc))
        except Exception as e:
            ff.append(finding("ORX-080", evidence=type(e).__name__ + ": " + str(e), file=doc.display))
    return ff
