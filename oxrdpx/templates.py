from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional, Tuple

from .rules import RULES
from .severity import CATEGORIES, PRODUCTS

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "xrdp": ("xrdp-hardened.ini", textwrap.dedent("""\
        ; OXrdpX hardened xrdp.ini baseline — owlsec.org
        [Globals]
        address=127.0.0.1
        port=3389
        fork=true
        tcp_nodelay=true
        tcp_keepalive=true
        security_layer=tls
        crypt_level=high
        certificate=/etc/xrdp/cert.pem
        key_file=/etc/xrdp/key.pem
        ssl_protocols=TLSv1.2, TLSv1.3
        tls_ciphers=HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP:!CAMELLIA
        allow_channels=false
        allow_multimon=false
        bitmap_cache=true
        bulk_compression=true
        max_bpp=32
        use_fastpath=both

        [Logging]
        LogFile=xrdp.log
        LogLevel=INFO
        EnableSyslog=true
        SyslogLevel=INFO

        [Channels]
        rdpdr=false
        rdpsnd=false
        cliprdr=false
        drdynvc=false
        rail=false
        xrdpvr=false

        [Xorg]
        name=Xorg
        lib=libxup.so
        username=ask
        password=ask
        ip=127.0.0.1
        port=-1
        code=20
        """)),
    "sesman": ("sesman-hardened.ini", textwrap.dedent("""\
        ; OXrdpX hardened sesman.ini baseline — owlsec.org
        [Globals]
        ListenAddress=127.0.0.1
        ListenPort=3350
        EnableUserWindowManager=true
        UserWindowManager=startwm.sh
        DefaultWindowManager=startwm.sh
        AllowRootLogin=false
        AllowAlternateShells=false
        MaxLoginRetry=3
        AlwaysGroupCheck=true
        AllowedGroups=xrdpusers
        RestrictOutboundClipboard=all
        RestrictInboundClipboard=all
        KillDisconnected=true
        DisconnectedTimeLimit=30
        IdleTimeLimit=60
        Policy=Default
        X11DisplayOffset=10
        MaxSessions=50
        FileUmask=0077

        [Logging]
        LogFile=xrdp-sesman.log
        LogLevel=INFO
        EnableSyslog=true
        SyslogLevel=INFO

        [Sessions]
        X11DisplayOffset=10
        MaxSessions=50
        KillDisconnected=true
        IdleTimeLimit=60
        DisconnectedTimeLimit=30

        [Security]
        AllowRootLogin=false
        MaxLoginRetry=3
        AlwaysGroupCheck=true
        AllowAlternateShells=false
        """)),
    "tigervnc": ("tigervnc-hardened.conf", textwrap.dedent("""\
        ## OXrdpX hardened TigerVNC config — owlsec.org
        session=gnome
        geometry=1280x800
        localhost=1
        SecurityTypes=TLSVnc,X509Vnc
        PasswordFile=/home/USER/.vnc/passwd
        BlacklistThreshold=5
        BlacklistTimeout=0
        SendCutText=0
        AcceptCutText=0
        UseIPv6=0
        rfbport=5901
        """)),
    "x11vnc": ("x11vncrc-hardened", textwrap.dedent("""\
        # OXrdpX hardened x11vncrc — owlsec.org
        localhost
        rfbauth /home/USER/.vnc/passwd
        ssl /etc/x11vnc/server.pem
        forever
        owait
        deny
        """)),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("xrdp", "sesman", "tigervnc", "x11vnc"))

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "ORX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + {"all": "xrdp / sesman / VNC"}.get(
             r["product"], PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
