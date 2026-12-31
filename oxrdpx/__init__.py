# OXrdpX — Remote-Desktop Server Configuration Auditor
# Offline, read-only auditor for xrdp, xrdp-sesman, TigerVNC, x11vnc and
# TightVNC configurations. Parses INI / key-value / flag and x11vnc configs,
# decodes VNC password files (DES), parses X.509 certificates (pure-Python DER),
# and audits encryption, TLS, authentication, lockout, channel redirection,
# exposure, logging, hygiene, unit-file secrets and permissions across products.
# Severity-scored into a grade, with hardened templates and TXT / Markdown /
# JSON / CSV / SARIF export.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
