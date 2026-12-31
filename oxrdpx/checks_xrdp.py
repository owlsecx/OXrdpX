from __future__ import annotations

import os
from .presence import path_exists, path_is_file
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from .config_store import CONFIG
from .context import _LEGACY_TLS_RE, _SNAKEOIL_HINTS, _WEAK_CIPHER_RE, host_scope, is_group_writable, is_weak_password, is_world_readable, is_world_writable, mask_secret, mode_str, tb
from .doc import Doc
from .rules import finding
from .x509 import load_cert_info

def _ini_line(doc: Doc, section: str, key: str) -> int:
    return doc.ini.get_line(section, key) if doc.ini else 0

def _tls_file(doc: Doc, keys: Tuple[str, ...], default: str) -> str:
    """Configured path, or the default file if it lies beside the configuration."""
    for k in keys:
        v = doc.ini.get("Globals", k) if doc.ini else None
        if v:
            return v
    beside = doc.paths[0].parent / default if doc.paths else None
    if beside is None or not path_exists(beside):
        return ""
    return doc.ctx.display(beside) if doc.ctx.root else os.path.abspath(beside)


def _cert_and_key(doc: Doc) -> Tuple[str, str]:
    return (_tls_file(doc, ("certificate", "cert_file"), "cert.pem"),
            _tls_file(doc, ("key_file", "keyfile"), "key.pem"))


_PORT_RE = re.compile(r"^(?:tcp6?://)(.*):(\d+)$", re.I)


def _listeners(doc: Doc) -> List[Tuple[str, int]]:
    """(host, port) of every TCP listener; `port` may be a list of numbers and tcp://host:port."""
    addr = doc.ini.get("Globals", "address") or doc.ini.get("Globals", "listen_address") or "0.0.0.0"
    spec = doc.ini.get("Globals", "port") or doc.ini.get("Globals", "port1") or "3389"
    out = []
    for part in re.split(r"[\s,]+", spec.strip()):
        m = _PORT_RE.match(part)
        if m:
            host = m.group(1).strip("{}")
            if host == ".":
                host = "::1" if part.lower().startswith("tcp6") else "127.0.0.1"
            out.append((host or "0.0.0.0", int(m.group(2))))
        elif part.isdigit():
            out.append((addr, int(part)))
    return out                          # unix:// and vsock:// are no network listeners


def check_xrdp_encryption(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not doc.ini:
        return ff
    disp = doc.display
    sl = (doc.ini.get("Globals", "security_layer") or "").strip().lower()
    cl = (doc.ini.get("Globals", "crypt_level") or "").strip().lower()
    cert = _cert_and_key(doc)[0]
    if sl == "rdp":
        ff.append(finding("ORX-001", evidence="security_layer=rdp", file=disp,
                          line=_ini_line(doc, "Globals", "security_layer")))
    elif sl in ("", "negotiate"):
        if not cert:
            ff.append(finding("ORX-023", evidence="security_layer=" + (sl or "<default negotiate>") +
                              ", no certificate=", file=disp,
                              line=_ini_line(doc, "Globals", "security_layer")))
        elif sl == "negotiate":
            ff.append(finding("ORX-075", evidence="security_layer=negotiate (TLS not forced)",
                              file=disp, line=_ini_line(doc, "Globals", "security_layer")))
    if cl in ("low", "none"):
        ff.append(finding("ORX-002", evidence="crypt_level=" + cl, file=disp,
                          line=_ini_line(doc, "Globals", "crypt_level")))
    elif cl == "medium":
        ff.append(finding("ORX-003", evidence="crypt_level=medium", file=disp,
                          line=_ini_line(doc, "Globals", "crypt_level")))
    return ff

def check_xrdp_tls(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not doc.ini:
        return ff
    disp = doc.display
    cert, key = _cert_and_key(doc)
    base = doc.paths[0].parent if doc.paths else None
    if not cert or not key:
        # a single copied file says nothing about its neighbours
        here = bool(doc.ctx.root) or str(doc.paths[0]).startswith("/etc/")
        ff.append(finding("ORX-004", evidence=("certificate" if not cert else "key_file") +
                          " not set and no " + ("cert.pem" if not cert else "key.pem") + " beside the configuration",
                          file=disp, severity=None if here else "low"))
    for label, hint in (("certificate", cert), ("key_file", key)):
        if not hint:
            continue
        target = os.path.realpath(doc.ctx.real(hint, base)).lower()
        if any(s in hint.lower() or s in os.path.basename(target) for s in _SNAKEOIL_HINTS):
            ff.append(finding("ORX-004", evidence=label + "=" + hint + " (snakeoil/default)",
                              file=disp, line=_ini_line(doc, "Globals", label), severity="medium",
                              title="xrdp uses the default certificate of the distribution"))
    if cert:
        cp = doc.ctx.real(cert, base)
        if not path_is_file(cp):
            ff.append(finding("ORX-004", evidence="certificate file missing: " + cert, file=disp,
                              line=_ini_line(doc, "Globals", "certificate")))
        else:
            info = load_cert_info(cp)
            if not info:
                ff.append(finding("ORX-004", evidence="certificate unreadable/unparsable: " + cert,
                                  file=disp))
            else:
                if info.get("self_signed"):
                    ff.append(finding("ORX-005",
                                      evidence="subject=" + str(info.get("subject", ""))[:80],
                                      file=disp))
                na = info.get("not_after")
                if isinstance(na, datetime):
                    now = datetime.now(timezone.utc)
                    if na < now:
                        ff.append(finding("ORX-006", evidence="notAfter=" + na.isoformat(),
                                          file=disp))
                    else:
                        days = (na - now).days
                        if days <= int(CONFIG.get("cert_warn_days", 30)):
                            ff.append(finding("ORX-007", evidence="notAfter=" + na.isoformat() +
                                              " (" + str(days) + "d)", file=disp))
                sig = (info.get("sig_alg") or "").lower()
                if "md5" in sig or "sha1" in sig:
                    ff.append(finding("ORX-009", evidence="sigAlg=" + info.get("sig_alg", ""),
                                      file=disp))
                bits = info.get("key_bits") or 0
                if info.get("key_type") == "RSA" and bits and bits < int(CONFIG.get("min_rsa_bits", 2048)):
                    ff.append(finding("ORX-008", evidence="RSA " + str(bits) + " bits", file=disp))
                subj = info.get("subject") or ""
                if "CN=localhost" in subj or "CN=example" in subj:
                    ff.append(finding("ORX-077", evidence=subj[:80], file=disp))
    if key:
        kp = doc.ctx.real(key, base)
        if path_is_file(kp):
            if is_world_readable(kp) or is_world_writable(kp) or is_group_writable(kp):
                ff.append(finding("ORX-024", evidence="key mode " + mode_str(kp),
                                  file=doc.ctx.display(kp)))
            if is_world_readable(kp):
                ff.append(finding("ORX-024", evidence="key world-readable mode " + mode_str(kp),
                                  file=doc.ctx.display(kp)))
        else:
            ff.append(finding("ORX-004", evidence="key_file missing: " + key, file=disp))

    protos = doc.ini.get("Globals", "ssl_protocols") or doc.ini.get("Globals", "ssl_protocol") or ""
    if protos and _LEGACY_TLS_RE.search(protos):
        ff.append(finding("ORX-010", evidence="ssl_protocols=" + protos, file=disp,
                          line=_ini_line(doc, "Globals", "ssl_protocols")))
    ciphers = (doc.ini.get("Globals", "tls_ciphers") or
               doc.ini.get("Globals", "openssl_ciphers") or
               doc.ini.get("Globals", "ssl_ciphers") or "")
    if ciphers:
        tokens = [c for c in re.split(r"[:\s,]+", ciphers) if c and not c.startswith("!")]
        weak = [c for c in tokens if _WEAK_CIPHER_RE.search(c)]
        if weak or re.search(r"(?<![!\w])(LOW|SSLv3|EXPORT|aNULL|eNULL|ALL)(?!\w)", ciphers, re.I):
            ff.append(finding("ORX-011", evidence="tls_ciphers=" + ciphers[:100], file=disp,
                              line=_ini_line(doc, "Globals", "tls_ciphers") or
                              _ini_line(doc, "Globals", "openssl_ciphers")))
    else:
        sl = (doc.ini.get("Globals", "security_layer") or "").lower()
        if sl in ("tls", "negotiate"):
            ff.append(finding("ORX-012", evidence="tls_ciphers unset", file=disp))
    return ff

def check_xrdp_exposure(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not doc.ini:
        return ff
    disp = doc.display
    for addr, port in _listeners(doc):
        scope = host_scope(addr)
        line = _ini_line(doc, "Globals", "address") or _ini_line(doc, "Globals", "port")
        if scope == "wildcard":
            ff.append(finding("ORX-013", evidence="address=" + addr + " port=" + str(port), file=disp, line=line))
        elif scope == "public":
            ff.append(finding("ORX-013", evidence="address=" + addr + " (public)", file=disp,
                              line=line, severity="high"))
        if port == 3389 and scope in ("wildcard", "public", "private"):
            ff.append(finding("ORX-014", evidence="port=3389", file=disp,
                              line=_ini_line(doc, "Globals", "port")))
    return ff

def check_xrdp_auth(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not doc.ini:
        return ff
    disp = doc.display
    has_pamish = False
    for sec, key, val, ln in doc.ini.all_items():
        if sec.lower() in ("globals", "logging", "channels"):
            continue
        kl = key.lower()
        if kl == "username" and val and val.lower() not in ("ask", "askme", ""):
            # fixed username alone is medium; with password critical
            pass
        if kl == "password":
            if val.lower() in ("ask", "askme"):
                continue
            if val == "" or val.lower() in ("empty", "none"):
                ff.append(finding("ORX-016", evidence="[" + sec + "] password=<blank>",
                                  file=disp, line=ln))
            else:
                ff.append(finding("ORX-015", evidence="[" + sec + "] password=" + mask_secret(val),
                                  file=disp, line=ln))
                if is_weak_password(val):
                    ff.append(finding("ORX-017", evidence="[" + sec + "] password=" + mask_secret(val),
                                      file=disp, line=ln))
        if kl == "lib" and "pam" in val.lower():
            has_pamish = True
    if not has_pamish:
        ff.append(finding("ORX-079", evidence="no explicit PAM session lib detected in xrdp.ini",
                          file=disp, severity="info"))
    return ff

def check_xrdp_channels(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not doc.ini:
        return ff
    disp = doc.display
    chans: Dict[str, str] = {}
    for sec, key, val, ln in doc.ini.all_items():
        kl = key.lower()
        if kl.startswith("channel."):
            chans[kl.split(".", 1)[1]] = val
        elif sec.lower() == "channels":
            chans[kl] = val
    for name in ("cliprdr", "clipboard"):
        v = chans.get(name)
        if v is not None and tb(v) is True:
            ff.append(finding("ORX-018", evidence="channel." + name + "=" + str(v), file=disp))
        elif v is None and doc.ini.get("Globals", "allow_channels", "true"):
            pass
    if tb(chans.get("rdpdr")) is True or tb(doc.ini.get("Globals", "enable_file_transfer")) is True:
        ff.append(finding("ORX-019", evidence="rdpdr / enable_file_transfer enabled", file=disp))
    if tb(chans.get("rdpsnd")) is True and tb(chans.get("cliprdr")) is True:
        # already covered
        pass
    allow = doc.ini.get("Globals", "allow_channels")
    if allow is not None and tb(allow) is True and not chans:
        ff.append(finding("ORX-018", evidence="allow_channels=true (all default channels)", file=disp,
                          line=_ini_line(doc, "Globals", "allow_channels")))
    return ff

def check_xrdp_logging(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not doc.ini:
        return ff
    disp = doc.display
    lvl = (doc.ini.get("Logging", "LogLevel") or doc.ini.get("Globals", "LogLevel") or "").upper()
    if lvl in ("DEBUG", "TRACE", "ALL"):
        ff.append(finding("ORX-020", evidence="LogLevel=" + lvl, file=disp))
        ff.append(finding("ORX-021", evidence="verbose logging may capture secrets", file=disp))
    return ff

def check_xrdp_hygiene(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not doc.ini:
        return ff
    disp = doc.display
    for sec, key, ln in doc.ini.duplicates:
        ff.append(finding("ORX-071", evidence="[" + sec + "] " + key, file=disp, line=ln))
    for sec, key, ln in doc.ini.unknown_keys[:12]:
        ff.append(finding("ORX-022", evidence="[" + sec + "] " + key, file=disp, line=ln))
    return ff

def xrdp_summary(doc: Doc) -> Dict[str, Any]:
    s: Dict[str, Any] = {"role": "xrdp server"}
    if not doc.ini:
        return s
    s["security_layer"] = doc.ini.get("Globals", "security_layer") or "<default>"
    s["crypt_level"] = doc.ini.get("Globals", "crypt_level") or "<default>"
    s["address"] = doc.ini.get("Globals", "address") or "0.0.0.0"
    s["port"] = doc.ini.get("Globals", "port") or "3389"
    s["certificate"] = doc.ini.get("Globals", "certificate") or "<none>"
    return s

def audit_xrdp(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (check_xrdp_encryption, check_xrdp_tls, check_xrdp_exposure,
               check_xrdp_auth, check_xrdp_channels, check_xrdp_logging, check_xrdp_hygiene):
        try:
            ff.extend(fn(doc))
        except Exception as e:
            ff.append(finding("ORX-080", evidence=type(e).__name__ + ": " + str(e), file=doc.display))
    return ff
