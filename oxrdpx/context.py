from __future__ import annotations

import ipaddress
import re
import stat
from pathlib import Path
from typing import Any, List, Optional, Set

from .config_store import CONFIG

_WEAK_PASSWORDS: Set[str] = {
    "", "password", "password1", "password123", "passwd", "pass", "admin", "administrator",
    "root", "toor", "vnc", "vncpass", "vncpassword", "xrdp", "x11vnc", "tigervnc", "tightvnc",
    "123456", "12345678", "123456789", "1234", "12345", "111111", "000000", "qwerty",
    "letmein", "welcome", "changeme", "secret", "default", "test", "guest", "user", "login",
    "passw0rd", "p@ssw0rd", "remote", "desktop", "server", "ubuntu", "debian", "centos",
    "raspberry", "pi", "oracle", "manager", "monitor", "viewonly", "view", "readonly",
}

_WEAK_CIPHER_RE = re.compile(
    r"(NULL|EXPORT|_anon_|ANON|RC4|_DES_|DES40|3DES|DES_EDE|_MD5|IDEA|SEED|"
    r"^TLS_RSA_WITH_|^SSL_RSA_|_CBC_SHA$|PSK|aNULL|eNULL)", re.I)

_LEGACY_TLS_RE = re.compile(
    r"(SSLv?2|SSLv?3|TLSv?1(\.0)?|TLSv?1\.1|TLS1(\.0)?|TLS1\.1)(?!\.[23])", re.I)

_XRDP_KNOWN_KEYS: Set[str] = {
    "address", "port", "port1", "fork", "tcp_nodelay", "tcp_keepalive", "tcp_send_buffer_bytes",
    "tcp_recv_buffer_bytes", "security_layer", "crypt_level", "certificate", "key_file",
    "ssl_protocols", "tls_ciphers", "openssl_ciphers", "autorun", "allow_channels", "allow_multimon",
    "bitmap_cache", "bitmap_compression", "bulk_compression", "max_bpp", "new_cursors", "use_fastpath",
    "blue", "green", "red", "grey", "black", "error_window", "enable_token_login", "use_vsocket",
    "hidelogwindow", "require_credentials", "bulk_compression", "channel.rdpdr", "channel.rdpsnd",
    "channel.cliprdr", "channel.drdynvc", "channel.rail", "channel.xrdpvr", "name", "lib", "username",
    "password", "ip", "port", "code", "xserverbpp", "delay_ms", "chansrvport", "pamerrortxt",
    "dns_name", "enable_file_transfer", "enable_printer", "enable_port", "enable_smartcard",
    "LogFile", "LogLevel", "EnableSyslog", "SyslogLevel", "EnableConsole", "ConsoleLevel",
    "EnableProcessGroup", "AlwaysOnTop", "ls_top_window_bg_color", "ls_width", "ls_height",
    "ini_version", "use_vsock", "fuse_mount_name", "require_credentials", "runtime_user", "runtime_group",
    "h264_encoder", "disabled_encodings_mask", "pamusername", "pampassword", "pamsessionmng", "domain_user_separator",
}

_SESMAN_KNOWN_KEYS: Set[str] = {
    "ListenAddress", "ListenPort", "EnableUserWindowManager", "UserWindowManager",
    "DefaultWindowManager", "Param", "ParamX11", "ParamXvnc", "ParamXorg",
    "AllowRootLogin", "MaxLoginRetry", "TerminalServerUsers", "TerminalServerAdmins",
    "AlwaysGroupCheck", "RestrictOutboundClipboard", "RestrictInboundClipboard",
    "DisconnectedTimeLimit", "IdleTimeLimit", "KillDisconnected", "Policy",
    "SessionVariables", "X11DisplayOffset", "MaxSessions", "KillDisconnected",
    "FileUmask", "EnableSyslog", "LogLevel", "LogFile", "SyslogLevel",
    "AllowAlternateShells", "AllowAlternateShell", "ReconnectScript", "SessionSockdirGroup", "FuseMountNameColonCharReplacement",
    "FileUmask", "FuseDirectIO", "xrdp.ini", "AllowedUsers", "AllowedGroups", "DeniedUsers", "DeniedGroups",
    "PasswdFile", "NoNewPrivileges", "FuseMountName", "EnableFuseMount",
    "SecurityLayer", "Certificate", "KeyFile", "SSLProtocols", "TLSCiphers",
}

_TIGERVNC_KEYS: Set[str] = {
    "session", "geometry", "depth", "dpi", "desktop", "localhost", "alwaysshared",
    "nevershared", "SecurityTypes", "PasswordFile", "PlainUsers", "PamUsername",
    "BlacklistThreshold", "BlacklistTimeout", "UseIPv6", "rfbport", "rfbwait",
    "SendCutText", "AcceptCutText", "AcceptPointerEvents", "AcceptKeyEvents",
    "AcceptSetDesktopSize", "QueryConnect", "QueryConnectTimeout", "IdleTimeout",
    "MaxConnectionTime", "MaxIdleTime", "MaxDisconnectionTime", "FrameRate",
    "compareFB", "ZlibLevel", "ImprovedHextile", "Protocol3.3", "RemapKeys",
}

_SENSITIVE_ENV_RE = re.compile(
    r"(PASS(WORD|WD)?|SECRET|TOKEN|KEY|CREDENTIAL|AUTH|PWD|RFBAUTH)", re.I)

_HOOK_DANGER_RE = re.compile(
    r"(\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bbash\s+-c\b|\bsh\s+-c\b|\bsudo\b|"
    r"\| *sh\b|\| *bash\b|/dev/tcp/|python\s+-c|perl\s+-e)", re.I)

_SNAKEOIL_HINTS = ("snakeoil", "self-signed", "localhost", "example.com", "changeme",
                   "/etc/ssl/certs/ssl-cert-snakeoil", "ssl-cert-snakeoil")

# ═══════════════════════════════════════════════════════════════
# PATH HELPERS (--root aware)
# ═══════════════════════════════════════════════════════════════

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0", "::0"):
        return "wildcard"
    if h.lower() in ("localhost", "localhost.localdomain"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"

def tb(v: Any) -> Optional[bool]:
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    if s in ("true", "1", "yes", "on", "enabled", "enable", "all"):
        return True
    if s in ("false", "0", "no", "off", "disabled", "disable", "none", ""):
        return False
    return None

def as_int(v: Any, default: Optional[int] = None) -> Optional[int]:
    try:
        return int(str(v).strip().split()[0])
    except (ValueError, IndexError, TypeError):
        return default

def addr_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, list):
        out: List[str] = []
        for x in v:
            out.extend(addr_list(x))
        return out
    return [p for p in re.split(r"[\s,;]+", str(v).strip()) if p]

def is_weak_password(pw: str) -> bool:
    p = (pw or "").strip()
    if p.lower() in _WEAK_PASSWORDS:
        return True
    if p.isdigit() and len(p) <= 8:
        return True
    if len(set(p.lower())) <= 2 and len(p) <= 10:
        return True
    return False
