from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .checks_xrdp import _ini_line, check_xrdp_hygiene
from .context import _SENSITIVE_ENV_RE, as_int, host_scope, is_world_readable, is_world_writable, mask_secret, mode_str, tb
from .doc import Doc
from .rules import finding

def check_sesman(doc: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not doc.ini:
        return ff
    disp = doc.display
    g = "Globals"
    # some versions use [Security] / [Sessions]
    def gget(*keys: str) -> Tuple[Optional[str], str, int]:
        for sec in ("Globals", "Security", "Sessions", "Logging"):
            for k in keys:
                v = doc.ini.get(sec, k) if doc.ini else None
                if v is not None:
                    return v, sec, _ini_line(doc, sec, k)
        return None, g, 0

    ar, sec, ln = gget("AllowRootLogin")
    if ar is None or tb(ar) is True:
        ff.append(finding("ORX-030", evidence="AllowRootLogin=" + str(ar if ar is not None else "<default true>"),
                          file=disp, line=ln))

    aa, sec, ln = gget("AllowAlternateShells")
    if aa is not None and tb(aa) is True:
        ff.append(finding("ORX-031", evidence="AllowAlternateShells=" + str(aa), file=disp, line=ln))
    elif aa is None:
        ff.append(finding("ORX-031", evidence="AllowAlternateShells unset (often defaults true)",
                          file=disp, severity="medium"))

    mr, sec, ln = gget("MaxLoginRetry")
    if mr is None:
        ff.append(finding("ORX-032", evidence="MaxLoginRetry unset", file=disp))
    else:
        n = as_int(mr, 0) or 0
        if n == 0:
            ff.append(finding("ORX-032", evidence="MaxLoginRetry=0", file=disp, line=ln))
        elif n > 10:
            ff.append(finding("ORX-033", evidence="MaxLoginRetry=" + str(n), file=disp, line=ln))

    au, _, _ = gget("AllowedUsers")
    ag, _, ln = gget("AllowedGroups", "TerminalServerUsers")
    if not (au or ag):
        ff.append(finding("ORX-034", evidence="AllowedUsers/AllowedGroups unset", file=disp))
    else:
        agc, _, ln2 = gget("AlwaysGroupCheck")
        if ag and (agc is None or tb(agc) is False):
            ff.append(finding("ORX-045", evidence="AlwaysGroupCheck=" + str(agc), file=disp, line=ln2))

    roc, _, ln = gget("RestrictOutboundClipboard")
    if roc is None or str(roc).lower() in ("none", "false", "0", ""):
        ff.append(finding("ORX-035", evidence="RestrictOutboundClipboard=" + str(roc), file=disp, line=ln))
    elif str(roc).lower() not in ("all", "true", "1") and "file" not in str(roc).lower():
        if "text" in str(roc).lower():
            ff.append(finding("ORX-076", evidence="RestrictOutboundClipboard=" + str(roc), file=disp, line=ln))

    ric, _, ln = gget("RestrictInboundClipboard")
    if ric is None or str(ric).lower() in ("none", "false", "0", ""):
        ff.append(finding("ORX-036", evidence="RestrictInboundClipboard=" + str(ric), file=disp, line=ln))

    kd, _, _ = gget("KillDisconnected")
    idle, _, _ = gget("IdleTimeLimit")
    disc, _, _ = gget("DisconnectedTimeLimit")
    if not (tb(kd) is True or (as_int(idle, 0) or 0) > 0 or (as_int(disc, 0) or 0) > 0):
        ff.append(finding("ORX-037", evidence="KillDisconnected=" + str(kd) +
                          " IdleTimeLimit=" + str(idle) + " DisconnectedTimeLimit=" + str(disc),
                          file=disp))

    # Policy sections
    if doc.ini and not any(s.lower().startswith("policy") or s.lower().startswith("group")
                           for s in doc.ini.section_names() if s.lower() != "globals"):
        ff.append(finding("ORX-038", evidence="no [Policy]/[Group] sections", file=disp, severity="low"))

    sv, _, ln = gget("SessionVariables")
    if sv and _SENSITIVE_ENV_RE.search(str(sv)):
        ff.append(finding("ORX-039", evidence="SessionVariables=" + mask_secret(sv)[:80], file=disp, line=ln))
    if doc.ini:
        for sec, key, val, ln in doc.ini.all_items():
            if sec.lower() == "sessionvariables" or (sec.lower() == "globals" and "session" in key.lower()):
                if _SENSITIVE_ENV_RE.search(key) or _SENSITIVE_ENV_RE.search(val):
                    ff.append(finding("ORX-039", evidence=key + "=" + mask_secret(val), file=disp, line=ln))

    lvl, _, ln = gget("LogLevel")
    if lvl and str(lvl).upper() in ("DEBUG", "TRACE", "ALL"):
        ff.append(finding("ORX-040", evidence="LogLevel=" + str(lvl), file=disp, line=ln))

    ms, _, ln = gget("MaxSessions")
    if ms is not None and (as_int(ms, 0) or 0) > 500:
        ff.append(finding("ORX-041", evidence="MaxSessions=" + str(ms), file=disp, line=ln))

    um, _, ln = gget("FileUmask")
    if um is not None:
        try:
            u = int(str(um), 8) if str(um).isdigit() or str(um).startswith("0") else int(str(um))
            if u & 0o077 == 0o077 or u == 0:
                pass  # restrictive
            elif (u & 0o007) == 0:
                pass
            else:
                # world bits present in umask means those bits are stripped — actually umask 0022 is common
                if u <= 0o002:
                    ff.append(finding("ORX-043", evidence="FileUmask=" + str(um), file=disp, line=ln))
        except ValueError:
            pass

    pf, _, ln = gget("PasswdFile")
    if pf:
        pp = doc.ctx.real(pf, doc.paths[0].parent if doc.paths else None)
        ev = "PasswdFile=" + pf
        if pp.is_file() and (is_world_readable(pp) or is_world_writable(pp)):
            ev += " mode=" + mode_str(pp)
            ff.append(finding("ORX-044", evidence=ev, file=disp, line=ln, severity="high"))
        else:
            ff.append(finding("ORX-044", evidence=ev, file=disp, line=ln))

    # listen address
    la, _, ln = gget("ListenAddress")
    if la and host_scope(la) == "wildcard":
        ff.append(finding("ORX-013", evidence="sesman ListenAddress=" + la, file=disp, line=ln,
                          title="sesman listens on all interfaces"))
    return ff

def sesman_summary(doc: Doc) -> Dict[str, Any]:
    s: Dict[str, Any] = {"role": "xrdp-sesman"}
    if not doc.ini:
        return s
    for k in ("AllowRootLogin", "MaxLoginRetry", "AllowAlternateShells",
              "RestrictOutboundClipboard", "AllowedGroups", "KillDisconnected"):
        for sec in ("Globals", "Security", "Sessions"):
            v = doc.ini.get(sec, k)
            if v is not None:
                s[k] = v
                break
        else:
            s[k] = "<unset>"
    return s

def audit_sesman(doc: Doc) -> List[Dict[str, Any]]:
    try:
        return check_sesman(doc) + check_xrdp_hygiene(doc)
    except Exception as e:
        return [finding("ORX-080", evidence=type(e).__name__ + ": " + str(e), file=doc.display)]
