<h1 align="center">🦉 OXrdpX</h1>

<p align="center"><b>Remote-Desktop Server Configuration Auditor</b><br/>
xrdp · xrdp-sesman · TigerVNC · x11vnc · TightVNC · encryption · TLS · auth · lockout · redirection · exposure</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OXrdpX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **OFFLINE &amp; READ-ONLY.** OXrdpX only reads configuration files; it never
> connects to a server, changes a setting or makes a network call. Audit only
> systems you own or are authorised to assess.

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems and data you own or have
> explicit written permission to assess. Unauthorised use is illegal.

## 📌 Overview

OXrdpX audits the configuration of **Linux remote-desktop servers** — `xrdp`,
`xrdp-sesman`, **TigerVNC**, **x11vnc** and **TightVNC** — entirely offline. It
parses each product's own format (INI, key-value, flag-style and `.x11vncrc`),
and includes a pure-Python **VNC password decoder** (the fixed-key DES scheme)
and an **X.509 certificate parser** (DER/PEM, no OpenSSL) so it can inspect the
actual keys, passwords and certificates a server would use.

It then checks what matters for remote-desktop exposure: weak or legacy
**encryption** and **TLS** (ciphers, protocol versions, self-signed / snakeoil
certs), **authentication** (null/none security types, root login, stored VNC
passwords), account **lockout**, **channel redirection** (clipboard, drives),
network **exposure** (bind address, scope), **logging**, systemd **unit-file
secrets**, config **hygiene** and file **permissions** — across every detected
product.

Findings are severity-scored into a **grade**, exported to **TXT**,
**Markdown**, **JSON**, **CSV** and **SARIF**, and the tool ships **hardened
configuration templates** for each product plus a VNC-password inspector.

## 💭 Why I built this

xrdp and the VNC servers each have their own config dialect and their own ways
of being insecure — `crypt_level=low`, `SecurityTypes=None`, a world-readable
`passwd` file, a snakeoil cert — and there was no single tool that read all of
them and told me, offline, what was weak. I especially wanted something that
could actually decode a VNC password file and parse the TLS cert in pure Python,
so I could audit a locked-down box without installing OpenSSL bindings or a VNC
client on it.

## ✨ Features

- **Products** — xrdp, xrdp-sesman, TigerVNC, x11vnc, TightVNC
- **Parsers** — INI, key-value, flag-style, `.x11vncrc`
- **Crypto** — pure-Python VNC password (DES) decode + X.509 (DER/PEM) parser
- **Checks** — encryption, TLS, auth, lockout, channel redirection, exposure, logging, hygiene
- **Secrets** — systemd unit-file secret exposure, stored password detection
- **Permissions** — world/group readable & writable config, key files
- **Scoring** — severity-weighted grade and posture
- **Templates** — hardened xrdp / sesman / tigervnc / x11vnc configs
- **Exports** — HTML, TXT, Markdown, JSON, CSV, SARIF
- Interactive menu, full CLI, root discovery scan, and a built-in demo
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any xrdp / VNC setting is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OXrdpX.git
cd OXrdpX
pip install .           # installs the `OXrdpX` command
# or: python3 -m oxrdpx
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OXrdpX                                   # interactive menu
OXrdpX --scan                             # discover & audit local configs
OXrdpX --xrdp /etc/xrdp/xrdp.ini --sesman /etc/xrdp/sesman.ini
OXrdpX -r /etc/xrdp -f sarif -o rdp.sarif
OXrdpX --tigervnc /etc/tigervnc/ --fail-on high
OXrdpX --template xrdp                    # print a hardened template
OXrdpX --demo                             # run against generated samples
OXrdpX --version
OXrdpX --root ./image -o report.html            # the file name decides the format
OXrdpX --root ./image --accept accepted.json    # known exceptions, see below
OXrdpX --root ./image --baseline old.json       # new and resolved findings
OXrdpX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a xrdp / VNC configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "ORX-018", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`oxrdpx/`): `identity`, `colours`, `ui`, `config_store`,
`severity`, `rules`, `context`, `vnc_crypto`, `x509`, `parsers`, `doc`,
`checks_xrdp`, `checks_sesman`, `checks_vnc`, `discovery`, `scoring`, `render`,
`report`, `output`, `templates`, `demo`, `interactive`, `menu`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `cli` and
`entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OXrdpX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
