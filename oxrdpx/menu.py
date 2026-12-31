from __future__ import annotations

from .interactive import module_compare
import sys
import time

from .colours import C, color, no_color
from .identity import __website__
from .interactive import _module_audit_product, module_about, module_audit_root, module_category_view, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings, module_vnc_passwd
from .ui import banner, clear, err, pause, terminal_width, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit xrdp",           "xrdp.ini security_layer / TLS / channels"),
    ("2",  C.GREEN,   "Audit sesman",         "AllowRootLogin / lockout / clipboard"),
    ("3",  C.GREEN,   "Audit TigerVNC",       "config, SecurityTypes, blacklist"),
    ("4",  C.GREEN,   "Audit x11vnc",         "x11vncrc / service args / -nopw"),
    ("5",  C.GREEN,   "Audit TightVNC",       "WinVNC / tightvnc config dumps"),
    ("6",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("7",  C.GREEN,   "Scan This Host",       "find configs locally (read-only)"),
    ("8",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("9",  C.CYAN,    "VNC Passwd Inspector", "decrypt & grade a VNC password file"),
    ("T",  C.MAGENTA, "Hardened Templates",   "secure xrdp / sesman / VNC baselines"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened sets"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": lambda: _module_audit_product("xrdp"),
    "2": lambda: _module_audit_product("sesman"),
    "3": lambda: _module_audit_product("tigervnc"),
    "4": lambda: _module_audit_product("x11vnc"),
    "5": lambda: _module_audit_product("tightvnc"),
    "6": module_audit_root,
    "7": module_scan_local,
    "8": module_category_view,
    "9": module_vnc_passwd,
    "T": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "C": module_compare, "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
